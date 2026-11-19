use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandDecision {
    Allow,
    RequireApproval(String),
    Deny(String),
}

#[derive(Debug, Clone)]
pub struct CommandChecker {
    deny: Vec<Regex>,
    approval: Vec<Regex>,
}

impl Default for CommandChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandChecker {
    pub fn new() -> Self {
        let deny_patterns = [
            r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+/",
            r"rm\s+-[a-z]*f[a-z]*r[a-z]*\s+/",
            r"--no-preserve-root",
            r"\bmkfs(\.|\s|$)",
            r"\bdd\b[^\n]*\bof=/dev/",
            r"\bformat\s+[a-z]:",
            r"\bshutdown\b",
            r"\breboot\b",
            r"\bpoweroff\b",
            r"\bhalt\b",
            r"\bbcdedit\b",
            r"\bvssadmin\s+delete",
            r"\bwbadmin\s+delete",
            r"\breg\s+delete\s+hklm",
            r"\bnet\s+user\b[^\n]*/add",
            r"\bnet\s+localgroup\b[^\n]*/add",
            r":\s*\(\s*\)\s*\{.*\};\s*:",
            r">\s*/dev/sd",
            r"\bcipher\s+/w",
        ];
        let approval_patterns = [
            r"\b(curl|wget)\b[^\n|]*\|\s*(ba)?sh\b",
            r"\b(ssh|scp|sftp)\b",
            r"\b(nc|ncat|netcat|socat)\b",
            r"\b(msfconsole|msfvenom|hydra|sqlmap|mimikatz|impacket|bloodhound)\b",
            r"\b(sudo|runas)\b",
            r"(?i)\bpowershell\b[^\n]*(-enc|-encodedcommand|\biex\b|invoke-expression)",
            r"\b(python|python3|perl|ruby|node)\s+-[ce]\b",
            r"\brm\s+-[a-z]*r[a-z]*f",
            r"\bdel\s+/[fsq]",
            r"\bchmod\s+777\b",
            r"\bchown\b",
        ];
        Self {
            deny: compile(&deny_patterns),
            approval: compile(&approval_patterns),
        }
    }

    pub fn check(&self, program: &str, args: &[String]) -> CommandDecision {
        let mut command = String::from(program);
        for arg in args {
            command.push(' ');
            command.push_str(arg);
        }
        for pattern in &self.deny {
            if pattern.is_match(&command) {
                return CommandDecision::Deny(format!(
                    "command matches destructive pattern: {}",
                    pattern.as_str()
                ));
            }
        }
        for pattern in &self.approval {
            if pattern.is_match(&command) {
                return CommandDecision::RequireApproval(format!(
                    "command requires approval: {}",
                    pattern.as_str()
                ));
            }
        }
        CommandDecision::Allow
    }
}

fn compile(patterns: &[&str]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| {
            regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .expect("static command-checker regex must compile")
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<std::path::PathBuf>,
    pub env: Vec<(String, String)>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            stdin: None,
            timeout: Duration::from_secs(120),
            max_output_bytes: 1_000_000,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn cwd(mut self, cwd: impl Into<std::path::PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn stdin(mut self, data: Vec<u8>) -> Self {
        self.stdin = Some(data);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn max_output_bytes(mut self, max: usize) -> Self {
        self.max_output_bytes = max;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub program: String,
    pub args: Vec<String>,
    pub status: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_root_deletion() {
        let checker = CommandChecker::new();
        let decision = checker.check("bash", &["-c".into(), "rm -rf / --no-preserve-root".into()]);
        assert!(matches!(decision, CommandDecision::Deny(_)));
    }

    #[test]
    fn blocks_format_and_disk_writes() {
        let checker = CommandChecker::new();
        assert!(matches!(
            checker.check("cmd", &["/C".into(), "format c: /q".into()]),
            CommandDecision::Deny(_)
        ));
        assert!(matches!(
            checker.check("dd", &["if=/tmp/x".into(), "of=/dev/sda".into()]),
            CommandDecision::Deny(_)
        ));
    }

    #[test]
    fn asks_for_approval_on_remote_shells() {
        let checker = CommandChecker::new();
        assert!(matches!(
            checker.check("ssh", &["user@host".into()]),
            CommandDecision::RequireApproval(_)
        ));
        assert!(matches!(
            checker.check("python", &["-c".into(), "print(1)".into()]),
            CommandDecision::RequireApproval(_)
        ));
    }

    #[test]
    fn allows_normal_recon_commands() {
        let checker = CommandChecker::new();
        assert_eq!(
            checker.check("nmap", &["-sV".into(), "127.0.0.1".into()]),
            CommandDecision::Allow
        );
        assert_eq!(
            checker.check("nuclei", &["-u".into(), "http://127.0.0.1".into()]),
            CommandDecision::Allow
        );
    }
}
