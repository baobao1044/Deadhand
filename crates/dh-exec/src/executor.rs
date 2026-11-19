use std::process::Stdio;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::command::{CommandChecker, CommandDecision, CommandOutcome, CommandSpec};

#[derive(Debug, Error)]
pub enum ExecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("command denied: {0}")]
    Denied(String),

    #[error("approval required: {0}")]
    ApprovalRequired(String),

    #[error("failed to start {program}: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
}

pub struct LocalExecutor {
    checker: CommandChecker,
    default_max_output: usize,
}

impl LocalExecutor {
    pub fn new(default_max_output: usize) -> Self {
        Self {
            checker: CommandChecker::new(),
            default_max_output,
        }
    }

    pub fn checker(&self) -> &CommandChecker {
        &self.checker
    }

    pub fn policy(&self, spec: &CommandSpec) -> CommandDecision {
        self.checker.check(&spec.program, &spec.args)
    }

    pub async fn run(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        self.run_inner(spec, false).await
    }

    pub async fn run_approved(&self, spec: &CommandSpec) -> Result<CommandOutcome, ExecError> {
        self.run_inner(spec, true).await
    }

    async fn run_inner(
        &self,
        spec: &CommandSpec,
        approved: bool,
    ) -> Result<CommandOutcome, ExecError> {
        match self.checker.check(&spec.program, &spec.args) {
            CommandDecision::Deny(reason) => return Err(ExecError::Denied(reason)),
            CommandDecision::RequireApproval(reason) if !approved => {
                return Err(ExecError::ApprovalRequired(reason));
            }
            _ => {}
        }

        let mut cmd = tokio::process::Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        for (key, value) in &spec.env {
            cmd.env(key, value);
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|source| ExecError::Spawn {
            program: spec.program.clone(),
            source,
        })?;
        let child_pid = child.id();

        match &spec.stdin {
            Some(input) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let input = input.clone();
                    tokio::spawn(async move {
                        use tokio::io::AsyncWriteExt;
                        let _ = stdin.write_all(&input).await;
                    });
                }
            }
            None => {
                drop(child.stdin.take());
            }
        }

        let stdout = child.stdout.take().ok_or_else(|| ExecError::Spawn {
            program: spec.program.clone(),
            source: std::io::Error::other("missing stdout pipe"),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| ExecError::Spawn {
            program: spec.program.clone(),
            source: std::io::Error::other("missing stderr pipe"),
        })?;

        let cap = if spec.max_output_bytes == 0 {
            self.default_max_output
        } else {
            spec.max_output_bytes
        };
        let out_task = tokio::spawn(read_limited(stdout, cap));
        let err_task = tokio::spawn(read_limited(stderr, cap));

        let (timed_out, status) = match tokio::time::timeout(spec.timeout, child.wait()).await {
            Ok(Ok(status)) => (false, status.code()),
            Ok(Err(error)) => {
                let _ = out_task.await;
                let _ = err_task.await;
                return Err(ExecError::Io(error));
            }
            Err(_) => {
                // Killing only the shell leaves grandchildren (find, grep,
                // background processes) holding the output pipes, which makes
                // the reader joins hang forever. Kill the whole tree.
                #[cfg(windows)]
                {
                    if let Some(pid) = child_pid {
                        let _ = std::process::Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/T", "/F"])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                (true, None)
            }
        };

        let (stdout_bytes, stdout_truncated) = match tokio::time::timeout(
            Duration::from_secs(3),
            out_task,
        )
        .await
        {
            Ok(Ok(Ok((bytes, truncated)))) => (bytes, truncated),
            _ => (Vec::new(), true),
        };
        let (stderr_bytes, stderr_truncated) = match tokio::time::timeout(
            Duration::from_secs(3),
            err_task,
        )
        .await
        {
            Ok(Ok(Ok((bytes, truncated)))) => (bytes, truncated),
            _ => (Vec::new(), true),
        };

        Ok(CommandOutcome {
            program: spec.program.clone(),
            args: spec.args.clone(),
            status,
            success: !timed_out && status == Some(0),
            stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
            stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
            truncated: stdout_truncated || stderr_truncated,
            timed_out,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }
}

async fn read_limited<R>(mut reader: R, cap: usize) -> std::io::Result<(Vec<u8>, bool)>
where
    R: AsyncRead + Unpin,
{
    let mut stored = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut total = 0usize;
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        total += read;
        if stored.len() < cap {
            let remaining = cap - stored.len();
            let take = remaining.min(read);
            stored.extend_from_slice(&chunk[..take]);
        }
    }
    Ok((stored, total > cap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn runs_a_simple_command() {
        let executor = LocalExecutor::new(10_000);
        let spec = if cfg!(windows) {
            CommandSpec::new("cmd").args(["/C", "echo hello"])
        } else {
            CommandSpec::new("sh").args(["-c", "echo hello"])
        };
        let outcome = executor.run(&spec).await.expect("command runs");
        assert!(outcome.success);
        assert!(outcome.stdout.contains("hello"));
        assert!(!outcome.timed_out);
    }

    #[tokio::test]
    async fn denies_destructive_commands() {
        let executor = LocalExecutor::new(10_000);
        let spec = if cfg!(windows) {
            CommandSpec::new("cmd").args(["/C", "format c: /q"])
        } else {
            CommandSpec::new("sh").args(["-c", "rm -rf /"])
        };
        let error = executor.run(&spec).await.expect_err("must be denied");
        assert!(matches!(error, ExecError::Denied(_)));
    }

    #[tokio::test]
    async fn requires_approval_for_remote_shells() {
        let executor = LocalExecutor::new(10_000);
        let spec = CommandSpec::new("ssh").arg("user@host");
        let error = executor
            .run(&spec)
            .await
            .expect_err("approval must be required");
        assert!(matches!(error, ExecError::ApprovalRequired(_)));
    }

    #[tokio::test]
    async fn enforces_timeout() {
        let executor = LocalExecutor::new(10_000);
        let spec = if cfg!(windows) {
            CommandSpec::new("cmd")
                .args(["/C", "ping", "-n", "5", "127.0.0.1"])
                .timeout(Duration::from_millis(150))
        } else {
            CommandSpec::new("sh")
                .args(["-c", "sleep 5"])
                .timeout(Duration::from_millis(150))
        };
        let outcome = executor.run(&spec).await.expect("spawned");
        assert!(outcome.timed_out);
        assert!(!outcome.success);
    }
}
