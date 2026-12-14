//! artex-core: Rust port of the ARTEX Go backend (P0 skeleton; domain modules ported in later phases).
//! Each module below is owned by exactly one P1 cluster node.
pub mod foundation;
pub mod users_auth;
pub mod companies;
pub mod config_settings;
pub mod tasks_core;
pub mod task_archives;
pub mod task_scope;
pub mod exploration;
pub mod findings;
pub mod assets;
pub mod coverage;
pub mod notifications;
pub mod intercept;
pub mod traffic;
pub mod llm_meters;
pub mod planner_dreamer;
pub mod chat_sideq;
pub mod misc_domains;
