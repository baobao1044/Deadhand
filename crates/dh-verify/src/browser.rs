use std::path::{Path, PathBuf};
use std::time::Duration;

use chromiumoxide::browser::{Browser, BrowserConfig};
use futures::StreamExt;
use serde::Serialize;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("browser launch failed: {0}")]
    Launch(String),

    #[error("browser page failed: {0}")]
    Page(String),

    #[error("browser evaluation failed: {0}")]
    Evaluation(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct XssExecution {
    pub url: String,
    pub payload: String,
    pub executed: bool,
    pub user_agent: Option<String>,
}

pub struct BrowserOracle {
    browser: Browser,
    handler: tokio::task::JoinHandle<()>,
    profile: PathBuf,
}

impl BrowserOracle {
    pub async fn launch() -> Result<Option<Self>, BrowserError> {
        let Some(chrome) = find_chrome() else {
            return Ok(None);
        };
        let profile = std::env::temp_dir().join(format!("deadhand-chrome-{}", std::process::id()));
        let profile_arg = format!("--user-data-dir={}", profile.display());
        let config = BrowserConfig::builder()
            .chrome_executable(chrome)
            .arg("--headless=new")
            .arg("--no-sandbox")
            .arg("--disable-gpu")
            .arg("--disable-dev-shm-usage")
            .arg("--no-first-run")
            .arg("--disable-background-networking")
            .arg(profile_arg)
            .build()
            .map_err(|error| BrowserError::Launch(error.to_string()))?;
        let (browser, mut handler) = Browser::launch(config)
            .await
            .map_err(|error| BrowserError::Launch(error.to_string()))?;
        let handle = tokio::spawn(async move { while let Some(_event) = handler.next().await {} });
        Ok(Some(Self {
            browser,
            handler: handle,
            profile,
        }))
    }

    pub async fn check_reflected_xss(
        &self,
        raw_url: &str,
        param: &str,
        payload: &str,
    ) -> Result<XssExecution, BrowserError> {
        let mut url = Url::parse(raw_url)
            .map_err(|error| BrowserError::InvalidUrl(format!("{raw_url}: {error}")))?;
        let mut pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        if let Some(existing) = pairs.iter_mut().find(|(key, _)| key == param) {
            existing.1 = payload.to_string();
        } else {
            pairs.push((param.to_string(), payload.to_string()));
        }
        url.query_pairs_mut().clear().extend_pairs(pairs);

        let page = self
            .browser
            .new_page("about:blank")
            .await
            .map_err(|error| BrowserError::Page(error.to_string()))?;
        page.goto(url.as_str())
            .await
            .map_err(|error| BrowserError::Page(error.to_string()))?;
        tokio::time::sleep(Duration::from_millis(900)).await;
        let executed: bool = page
            .evaluate("Boolean(window.__dh_xss === 1)")
            .await
            .map_err(|error| BrowserError::Evaluation(error.to_string()))?
            .into_value()
            .map_err(|error| BrowserError::Evaluation(error.to_string()))?;
        let user_agent = page
            .evaluate("navigator.userAgent")
            .await
            .ok()
            .and_then(|result| result.into_value::<String>().ok());
        let _ = page.close().await;
        Ok(XssExecution {
            url: url.to_string(),
            payload: payload.to_string(),
            executed,
            user_agent,
        })
    }

    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(4), self.browser.close()).await;
        let _ = self.browser.kill().await;
        self.handler.abort();
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

impl Drop for BrowserOracle {
    fn drop(&mut self) {
        self.handler.abort();
    }
}

pub fn find_chrome() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("DEADHAND_CHROME") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let candidates = [
        "C:/Program Files/Google/Chrome/Application/chrome.exe",
        "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
        "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
        "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ];
    candidates
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .map(Path::to_path_buf)
}
