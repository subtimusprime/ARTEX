//! Domain records for the configuration and settings stores.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const ERR_ACTIVE_LLM_PROFILE_DELETE: &str =
    "cannot delete the active LLM profile; activate another profile first";
pub const ERR_LLM_PROFILE_REFERENCES_CHANGED: &str =
    "LLM profile references changed while deleting; retry the request";
pub const ERR_LLM_PROFILE_NOT_FOUND: &str = "LLM profile not found";
pub const ERR_USER_INVALID: &str = "invalid user";
pub const SECRET_SETTING_KEYS: &[&str] = &[
    "dnslog_config",
    "brave_search_api_key",
    "tavily_search_api_key",
    "keenable_search_api_key",
    "web_search_proxy",
    "global_proxy",
    "proxy_check_url",
];

fn is_zero(value: &f64) -> bool {
    *value == 0.0
}

/// Stored user intent, not resolved provider capabilities (Go llmpolicy.Options).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmPolicyOptions {
    pub session_header_mode: String,
    pub session_recovery_mode: String,
    pub prompt_cache_key_mode: String,
}

impl LlmPolicyOptions {
    pub fn normalize(&mut self, header: &str) -> Result<(), String> {
        let header = header.trim();
        if self.session_header_mode.is_empty() {
            self.session_header_mode = if header.is_empty() { "off" } else { "custom" }.into();
        }
        if self.session_recovery_mode.is_empty() {
            self.session_recovery_mode = "off".into();
        }
        if self.prompt_cache_key_mode.is_empty() {
            self.prompt_cache_key_mode = "off".into();
        }
        for (field, value, allowed) in [
            (
                "session_header_mode",
                &self.session_header_mode,
                ["auto", "off", "custom"].as_slice(),
            ),
            (
                "session_recovery_mode",
                &self.session_recovery_mode,
                ["auto", "off"].as_slice(),
            ),
            (
                "prompt_cache_key_mode",
                &self.prompt_cache_key_mode,
                ["auto", "off", "session"].as_slice(),
            ),
        ] {
            if !allowed.contains(&value.as_str()) {
                return Err(format!("invalid {field} {value:?}"));
            }
        }
        if self.session_header_mode == "custom" {
            if header.is_empty()
                || !header
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
            {
                return Err("invalid session header name".into());
            }
            if matches!(
                header.to_ascii_lowercase().as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "x-api-key"
                    | "api-key"
                    | "host"
                    | "cookie"
                    | "content-type"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
            ) {
                return Err(format!("session header cannot replace {header}"));
            }
        }
        Ok(())
    }
}

/// Zero means inherit; -1 attempts explicitly disables retries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RetryRule {
    pub attempts: i64,
    pub interval_ms: i64,
}

impl RetryRule {
    pub fn clamped(self) -> Self {
        Self {
            attempts: self.attempts.clamp(-1, 20),
            interval_ms: self.interval_ms.clamp(0, 3_600_000),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RetryOverride {
    pub connect: RetryRule,
    pub empty: RetryRule,
    pub stream: RetryRule,
}

impl RetryOverride {
    pub fn clamped(self) -> Self {
        Self {
            connect: self.connect.clamped(),
            empty: self.empty.clamped(),
            stream: self.stream.clamped(),
        }
    }
}

// Deliberately no Debug: a loaded record can carry unredacted credentials.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmProfile {
    #[serde(flatten)]
    pub options: LlmPolicyOptions,
    pub id: i64,
    pub name: String,
    pub format: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub base_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    pub model: String,
    #[serde(skip)]
    pub api_key: String,
    #[serde(skip)]
    pub custom_headers: String,
    #[serde(skip)]
    pub clear_custom_headers: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key_hint: String,
    pub rate_per_second: f64,
    pub rate_per_minute: f64,
    pub context_window_k: i64,
    pub thinking_type: String,
    pub reasoning_effort: String,
    pub is_default: bool,
    pub priority: i64,
    pub pool_exclude: bool,
    pub streaming: bool,
    pub max_tokens: i64,
    pub max_tokens_field: String,
    pub session_header_key: String,
    pub user_agent: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub price_input_per_m: f64,
    #[serde(skip_serializing_if = "is_zero")]
    pub price_output_per_m: f64,
    #[serde(skip_serializing_if = "is_zero")]
    pub price_cache_read_per_m: f64,
    #[serde(skip_serializing_if = "is_zero")]
    pub price_cache_write_per_m: f64,
    pub retry: RetryOverride,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Agent {
    pub id: i64,
    pub key: String,
    pub name: String,
    pub description: String,
    pub role: String,
    pub builtin: bool,
    pub enabled: bool,
    pub llm_profile_id: Option<i64>,
    pub max_turns: i64,
    pub run_seconds: i64,
    pub web_search: bool,
    pub interactive_shell: bool,
    pub wrapup_prompt: String,
    pub wrapup_max_turns: i64,
    pub task_timeout_wrapup_prompt: String,
    pub task_timeout_wrapup_max_turns: i64,
    pub trigger_run_mode: String,
    pub trigger_merge_mode: String,
    pub trigger_max_parallel: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PromptVar {
    pub name: String,
    pub description: String,
    pub example: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptVersion {
    pub version: i64,
    #[serde(rename = "template_text")]
    pub template: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "ts")]
    pub created_at: DateTime<Utc>,
}

/// MCP args and environment are JSON. The store specializes `J` to its JSON type.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpServer<J> {
    pub id: i64,
    pub name: String,
    pub transport: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    pub args: Option<J>,
    pub env: Option<J>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub enabled: bool,
    pub insecure: bool,
    pub timeout_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connect_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connect_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connect_err: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpTool {
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentBindingCounts {
    pub mcp: std::collections::HashMap<i64, i64>,
    pub skill: std::collections::HashMap<i64, i64>,
    pub tools: std::collections::HashMap<String, i64>,
}

/// PostgreSQL connection components from the Go JSON configuration.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Database {
    pub dsn: String,
    pub host: String,
    pub port: i64,
    pub user: String,
    pub password: String,
    pub dbname: String,
    pub sslmode: String,
}
