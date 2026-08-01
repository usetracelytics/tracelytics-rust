use backtrace::Backtrace;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    pub dsn: String,
    pub endpoint: String,
    pub environment: String,
    pub release: String,
    pub enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dsn: String::new(),
            endpoint: "http://localhost:8080/api/v1/store".to_string(),
            environment: "production".to_string(),
            release: "1.0.0".to_string(),
            enabled: true,
        }
    }
}

pub struct TracelyticsClient {
    config: Config,
    client: reqwest::Client,
}

impl TracelyticsClient {
    pub fn new(config: Config) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_default();
        Self { config, client }
    }

    pub async fn capture_error<E: std::fmt::Display>(
        &self,
        error: E,
        request_context: Option<HashMap<String, String>>,
    ) -> Option<String> {
        if !self.config.enabled || self.config.dsn.is_empty() {
            return None;
        }

        let bt = Backtrace::new();
        let mut frames = Vec::new();
        let mut culprit = "main.rs:1".to_string();

        for frame in bt.frames() {
            for symbol in frame.symbols() {
                if let Some(filename) = symbol.filename() {
                    let file_str = filename.file_name().unwrap_or_default().to_string_lossy().to_string();
                    let line = symbol.lineno().unwrap_or(0);
                    let func = symbol.name().map(|n| n.to_string()).unwrap_or_else(|| "unknown".to_string());

                    if culprit == "main.rs:1" && !file_str.is_empty() {
                        culprit = format!("{}:{}", file_str, line);
                    }

                    frames.push(json!({
                        "file": file_str,
                        "abs_path": filename.to_string_lossy().to_string(),
                        "line": line,
                        "function": func
                    }));
                }
            }
        }

        let payload = json!({
            "title": format!("Error: {}", error),
            "culprit": culprit,
            "severity": "critical",
            "type": "error",
            "environment": self.config.environment,
            "release": self.config.release,
            "timestamp": Utc::now().to_rfc3339(),
            "stacktrace": { "frames": frames },
            "request_context": request_context.unwrap_or_default(),
            "tags": { "platform": "rust" }
        });

        let res = self.client
            .post(&self.config.endpoint)
            .header("Authorization", format!("Bearer {}", self.config.dsn))
            .header("Content-Type", "application/json")
            .header("X-Tracelytics-SDK", "tracelytics-rust/1.0.0")
            .json(&payload)
            .send()
            .await;

        if let Ok(response) = res {
            if response.status() == reqwest::StatusCode::CREATED {
                if let Ok(body) = response.json::<serde_json::Value>().await {
                    return body.get("data")?.get("event_id")?.as_str().map(|s| s.to_string());
                }
            }
        }

        None
    }
}
