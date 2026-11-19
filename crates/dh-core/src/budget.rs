use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::EngagementConfig;
use crate::error::{CoreError, CoreResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_tokens: u64,
    pub max_usd: f64,
    pub max_wall_secs: u64,
    pub max_requests: u64,
    pub max_steps: u32,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_tokens: 2_000_000,
            max_usd: 20.0,
            max_wall_secs: 7_200,
            max_requests: 50_000,
            max_steps: 2_000,
        }
    }
}

impl From<&EngagementConfig> for BudgetLimits {
    fn from(value: &EngagementConfig) -> Self {
        Self {
            max_tokens: value.budget_tokens,
            max_usd: value.budget_usd,
            max_wall_secs: value.budget_wall_secs,
            max_requests: value.budget_wall_secs * 50,
            max_steps: (value.max_agent_steps as u64 * value.max_parallel_agents as u64) as u32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub limits: BudgetLimits,
    pub tokens_used: u64,
    pub requests_used: u64,
    pub steps_used: u32,
    pub usd_used: f64,
    pub elapsed_secs: u64,
    pub stop_reason: Option<String>,
}

impl BudgetSnapshot {
    pub fn token_fraction(&self) -> f32 {
        if self.limits.max_tokens == 0 {
            return 0.0;
        }
        (self.tokens_used as f64 / self.limits.max_tokens as f64).min(1.0) as f32
    }

    pub fn usd_fraction(&self) -> f32 {
        if self.limits.max_usd <= 0.0 {
            return 0.0;
        }
        (self.usd_used / self.limits.max_usd).clamp(0.0, 1.0) as f32
    }

    pub fn time_fraction(&self) -> f32 {
        if self.limits.max_wall_secs == 0 {
            return 0.0;
        }
        (self.elapsed_secs as f64 / self.limits.max_wall_secs as f64).clamp(0.0, 1.0) as f32
    }
}

#[derive(Debug)]
pub struct BudgetTracker {
    limits: BudgetLimits,
    started: Instant,
    tokens: AtomicU64,
    requests: AtomicU64,
    steps: AtomicU32,
    usd_micros: AtomicU64,
    stop: Mutex<Option<String>>,
}

impl BudgetTracker {
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            started: Instant::now(),
            tokens: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            steps: AtomicU32::new(0),
            usd_micros: AtomicU64::new(0),
            stop: Mutex::new(None),
        }
    }

    pub fn limits(&self) -> &BudgetLimits {
        &self.limits
    }

    pub fn try_consume_tokens(&self, n: u64) -> CoreResult<()> {
        let used = self.tokens.fetch_add(n, Ordering::Relaxed) + n;
        if used > self.limits.max_tokens {
            let reason = format!("token budget exceeded: {used}/{}", self.limits.max_tokens);
            self.stop_with(reason.clone());
            return Err(CoreError::Budget(reason));
        }
        self.check()
    }

    pub fn try_consume_requests(&self, n: u64) -> CoreResult<()> {
        let used = self.requests.fetch_add(n, Ordering::Relaxed) + n;
        if used > self.limits.max_requests {
            let reason = format!(
                "request budget exceeded: {used}/{}",
                self.limits.max_requests
            );
            self.stop_with(reason.clone());
            return Err(CoreError::Budget(reason));
        }
        self.check()
    }

    pub fn try_step(&self) -> CoreResult<()> {
        let used = self.steps.fetch_add(1, Ordering::Relaxed) + 1;
        if used > self.limits.max_steps {
            let reason = format!("step budget exceeded: {used}/{}", self.limits.max_steps);
            self.stop_with(reason.clone());
            return Err(CoreError::Budget(reason));
        }
        self.check()
    }

    pub fn add_cost_usd(&self, usd: f64) -> CoreResult<()> {
        if !usd.is_finite() || usd < 0.0 {
            return Err(CoreError::InvalidInput(format!(
                "invalid cost value: {usd}"
            )));
        }
        let micros = (usd * 1_000_000.0).round() as u64;
        let used = self.usd_micros.fetch_add(micros, Ordering::Relaxed) + micros;
        let limit = (self.limits.max_usd * 1_000_000.0).round() as u64;
        if used > limit {
            let reason = format!(
                "cost budget exceeded: ${:.4}/${:.4}",
                used as f64 / 1e6,
                self.limits.max_usd
            );
            self.stop_with(reason.clone());
            return Err(CoreError::Budget(reason));
        }
        self.check()
    }

    pub fn check(&self) -> CoreResult<()> {
        if let Some(reason) = self.stop_reason() {
            return Err(CoreError::Budget(reason));
        }
        let elapsed = self.started.elapsed().as_secs();
        if elapsed > self.limits.max_wall_secs {
            let reason = format!(
                "wall-clock budget exceeded: {elapsed}s/{}s",
                self.limits.max_wall_secs
            );
            self.stop_with(reason.clone());
            return Err(CoreError::Budget(reason));
        }
        Ok(())
    }

    pub fn stop_with(&self, reason: impl Into<String>) {
        let mut guard = self.stop.lock().expect("budget mutex poisoned");
        if guard.is_none() {
            *guard = Some(reason.into());
        }
    }

    pub fn stop_reason(&self) -> Option<String> {
        self.stop.lock().expect("budget mutex poisoned").clone()
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            limits: self.limits.clone(),
            tokens_used: self.tokens.load(Ordering::Relaxed),
            requests_used: self.requests.load(Ordering::Relaxed),
            steps_used: self.steps.load(Ordering::Relaxed),
            usd_used: self.usd_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0,
            elapsed_secs: self.elapsed_secs(),
            stop_reason: self.stop_reason(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_budget_stops_the_run() {
        let tracker = BudgetTracker::new(BudgetLimits {
            max_tokens: 100,
            ..BudgetLimits::default()
        });
        assert!(tracker.try_consume_tokens(60).is_ok());
        let err = tracker.try_consume_tokens(60).unwrap_err();
        assert!(matches!(err, CoreError::Budget(_)));
        assert!(tracker.stop_reason().is_some());
    }

    #[test]
    fn cost_budget_stops_the_run() {
        let tracker = BudgetTracker::new(BudgetLimits {
            max_usd: 1.0,
            ..BudgetLimits::default()
        });
        tracker.add_cost_usd(0.5).unwrap();
        assert!(tracker.add_cost_usd(0.7).is_err());
    }
}
