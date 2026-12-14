#!/usr/bin/env python3
"""Parent-side P1 scaffolding: create collision-free domain modules in
artex-core + artex-db and pre-declare shared deps, so each P1 cluster child
owns exactly one module file in each crate and never edits lib.rs or Cargo.toml.
"""
from pathlib import Path

RS = Path(__file__).resolve().parent.parent

# domain clusters: each maps to one module file in artex-core (types) and
# one in artex-db (repositories). Owned by exactly one P1 cluster node.
MODULES = [
    "foundation", "users_auth", "companies", "config_settings",
    "tasks_core", "task_archives", "task_scope", "exploration",
    "findings", "assets", "coverage", "notifications", "intercept",
    "traffic", "llm_meters", "planner_dreamer", "chat_sideq", "misc_domains",
]

CORE_DEPS = (
    'serde = { version = "1", features = ["derive"] }\n'
    'serde_json = "1"\n'
    'thiserror = "1"\n'
    'chrono = { version = "0.4", features = ["serde"] }\n'
    'uuid = { version = "1", features = ["v4", "serde"] }\n')
DB_DEPS = (
    'artex-core = { path = "../artex-core" }\n'
    'sqlx = { version = "0.8", default-features = false, features = '
    '["runtime-tokio-rustls", "sqlite", "postgres", "macros", "chrono", "uuid", "json"] }\n'
    'tokio = { version = "1", features = ["rt-multi-thread", "macros"] }\n'
    'serde = { version = "1", features = ["derive"] }\n'
    'serde_json = "1"\n'
    'thiserror = "1"\n'
    'chrono = { version = "0.4", features = ["serde"] }\n'
    'uuid = { version = "1", features = ["v4", "serde"] }\n'
    'tracing = "0.1"\n')

def wire_crate(crate, deps_block):
    cdir = RS / crate
    src = cdir / "src"
    src.mkdir(parents=True, exist_ok=True)
    for m in MODULES:
        f = src / f"{m}.rs"
        if not f.exists():
            f.write_text(f"//! {crate}::{m} — owned by its P1 cluster node; do not edit from other nodes.\n")
    lib = src / "lib.rs"
    body = (f"//! {crate}: Rust port of the ARTEX Go backend (P0 skeleton; "
            f"domain modules ported in later phases).\n"
            f"//! Each module below is owned by exactly one P1 cluster node.\n")
    for m in MODULES:
        body += f"pub mod {m};\n"
    lib.write_text(body)
    # append [dependencies] once
    toml = cdir / "Cargo.toml"
    txt = toml.read_text()
    if "[dependencies]" not in txt:
        toml.write_text(txt.rstrip() + "\n\n[dependencies]\n" + deps_block)

wire_crate("artex-core", CORE_DEPS)
wire_crate("artex-db", DB_DEPS)
print("modules wired:", len(MODULES), "->", ", ".join(MODULES))
