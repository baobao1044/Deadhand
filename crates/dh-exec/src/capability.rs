use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use dh_core::config::ExecutorConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCapability {
    pub name: String,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub platform: String,
    pub shell: String,
    pub tools: Vec<ToolCapability>,
}

impl CapabilityReport {
    pub fn has(&self, name: &str) -> bool {
        self.tools
            .iter()
            .any(|tool| tool.name == name && tool.available)
    }

    pub fn get(&self, name: &str) -> Option<&ToolCapability> {
        self.tools.iter().find(|tool| tool.name == name)
    }
}

const TOOLS: &[&str] = &[
    "nmap",
    "nuclei",
    "ffuf",
    "subfinder",
    "amass",
    "httpx",
    "curl",
    "git",
    "bash",
    "powershell",
    "clang",
    "docker",
    "python3",
    "python",
    "node",
    "chrome",
];

pub async fn detect_capabilities(config: &ExecutorConfig) -> CapabilityReport {
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let shell = match config.shell {
        dh_core::config::ShellKind::Auto => {
            if find_on_path("bash").is_some() {
                "bash".to_string()
            } else if cfg!(windows) {
                "powershell".to_string()
            } else {
                "sh".to_string()
            }
        }
        dh_core::config::ShellKind::Bash => "bash".to_string(),
        dh_core::config::ShellKind::PowerShell => "powershell".to_string(),
    };

    let mut tools = Vec::with_capacity(TOOLS.len());
    for name in TOOLS {
        let configured = config.tool_paths.get(*name).map(PathBuf::from);
        let path = configured.filter(|p| p.exists()).or_else(|| {
            if *name == "chrome" {
                find_chrome()
            } else {
                find_on_path(name)
            }
        });
        let (version, note) = match &path {
            Some(bin) => {
                let version = probe_version(bin, name).await;
                (version, None)
            }
            None => (None, Some("not found".to_string())),
        };
        tools.push(ToolCapability {
            name: (*name).to_string(),
            available: path.is_some(),
            path: path.map(|p| p.display().to_string()),
            version,
            note,
        });
    }

    CapabilityReport {
        platform,
        shell,
        tools,
    }
}

async fn probe_version(bin: &Path, name: &str) -> Option<String> {
    let mut cmd = tokio::process::Command::new(bin);
    match name {
        "powershell" => {
            cmd.args([
                "-NoProfile",
                "-Command",
                "$PSVersionTable.PSVersion.ToString()",
            ]);
        }
        _ => {
            cmd.arg("--version");
        }
    }
    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr).to_string()
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    text.lines()
        .next()
        .map(|line| line.trim().chars().take(140).collect::<String>())
        .filter(|line| !line.is_empty())
}

fn find_chrome() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("DEADHAND_CHROME") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    [
        "C:/Program Files/Google/Chrome/Application/chrome.exe",
        "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
        "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
        "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    .iter()
    .map(Path::new)
    .find(|path| path.is_file())
    .map(Path::to_path_buf)
}

/// Locate an executable on PATH, honouring Windows executable extensions.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
            .split(';')
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };

    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        for ext in &exts {
            let candidate = if ext.is_empty() {
                dir.join(name)
            } else {
                dir.join(format!("{name}{ext}"))
            };
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_an_existing_shell_or_nothing() {
        // The test is environment-dependent, so only assert the invariant that
        // a returned path exists.
        if let Some(path) = find_on_path("bash").or_else(|| find_on_path("cmd")) {
            assert!(path.is_file());
        }
    }
}
