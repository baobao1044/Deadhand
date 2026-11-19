use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, rate: f64, burst: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(burst);
            self.last = now;
        }
    }

    fn wait_time(&mut self, rate: f64, burst: f64, now: Instant) -> Option<Duration> {
        self.refill(rate, burst, now);
        if self.tokens >= 1.0 || rate <= 0.0 {
            None
        } else {
            Some(Duration::from_secs_f64((1.0 - self.tokens) / rate))
        }
    }

    fn consume(&mut self) {
        self.tokens = (self.tokens - 1.0).max(0.0);
    }
}

struct LimiterState {
    global: Bucket,
    hosts: HashMap<String, Bucket>,
}

/// Token-bucket limiter with a global bucket and a per-host bucket.
/// A rate of zero disables limiting.
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    state: Mutex<LimiterState>,
}

impl RateLimiter {
    pub fn new(requests_per_second: u32) -> Self {
        let rate = requests_per_second as f64;
        // A burst of one keeps request spacing close to 1/rps instead of
        // allowing a full second's worth of requests to fire at once.
        let burst = 1.0;
        Self {
            rate,
            burst,
            state: Mutex::new(LimiterState {
                global: Bucket::new(burst),
                hosts: HashMap::new(),
            }),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.rate > 0.0
    }

    pub async fn acquire(&self, host: &str) {
        if self.rate <= 0.0 {
            return;
        }
        let host = host.trim().to_ascii_lowercase();
        loop {
            let wait = {
                let now = Instant::now();
                let mut state = self.state.lock();
                let global_wait = state.global.wait_time(self.rate, self.burst, now);
                let host_wait = state
                    .hosts
                    .entry(host.clone())
                    .or_insert_with(|| Bucket::new(self.burst))
                    .wait_time(self.rate, self.burst, now);

                match (global_wait, host_wait) {
                    (None, None) => {
                        state.global.consume();
                        if let Some(bucket) = state.hosts.get_mut(&host) {
                            bucket.consume();
                        }
                        None
                    }
                    (global, host) => Some(
                        global
                            .into_iter()
                            .chain(host)
                            .max()
                            .unwrap_or(Duration::from_millis(10)),
                    ),
                }
            };

            match wait {
                Some(delay) => {
                    tokio::time::sleep(delay.max(Duration::from_millis(1))).await;
                }
                None => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_limiter_is_immediate() {
        let limiter = RateLimiter::new(0);
        let start = Instant::now();
        for _ in 0..100 {
            limiter.acquire("example.com").await;
        }
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn limiter_enforces_a_second_request() {
        let limiter = RateLimiter::new(50); // 20ms per token
        let start = Instant::now();
        limiter.acquire("example.com").await;
        limiter.acquire("example.com").await;
        assert!(start.elapsed() >= Duration::from_millis(10));
    }
}
