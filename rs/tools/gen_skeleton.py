#!/usr/bin/env python3
"""P0 workspace generator: creates the rs/ Cargo workspace skeleton.
Mechanical scaffold only — contract manifests come from extract_contracts.py."""
from pathlib import Path

RS = Path(__file__).resolve().parent.parent  # .../artex-recon/rs

LIBS = ["artex-core", "artex-db", "artex-config", "artex-notify", "artex-llm",
        "artex-egress", "artex-evidence", "artex-guard", "artex-enrich",
        "artex-report", "artex-chatbridge", "artex-archivestore", "artex-mcp",
        "artex-traffic", "artex-intercept", "artex-sandbox", "artex-agent",
        "artex-server"]
BINS = [("runner", "artex-runner"), ("exec-wrap", "artex-exec-wrap"),
        ("nmap-shim", "artex-nmap"), ("egress-proxy", "artex-egress-proxy"),
        ("artex-main", "artex"), ("mcp-server", "artex-mcp-server"),
        ("mcp-bridge", "artex-mcp-bridge"), ("evidence-verify", "artex-evidence-verify"),
        ("archive-check", "artex-archive-check")]

(RS / "Cargo.toml").write_text(
    "[workspace]\nresolver = \"2\"\nmembers = [\n"
    + "".join(f'    "{c}",\n' for c in LIBS)
    + "".join(f'    "bins/{d}",\n' for d, _ in BINS)
    + "]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"AGPL-3.0-only\"\n"
    + "\n[workspace.lints.clippy]\nunused = \"deny\"\n")

(RS / "rust-toolchain.toml").write_text("[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"rustfmt\", \"clippy\"]\n")

def crate_toml(name, bin_name=None):
    t = f'[package]\nname = "{name}"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n\n'
    if bin_name:
        t += f'[[bin]]\nname = "{bin_name}"\npath = "src/main.rs"\n'
    return t

for c in LIBS:
    d = RS / c
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "Cargo.toml").write_text(crate_toml(c))
    (d / "src" / "lib.rs").write_text(f"//! {c}: Rust port of the ARTEX Go package (P0 skeleton; ported in later phases).\n")

for d, bin_name in BINS:
    p = RS / "bins" / d
    (p / "src").mkdir(parents=True, exist_ok=True)
    (p / "Cargo.toml").write_text(crate_toml(f"{bin_name}-bin", bin_name))
    (p / "src" / "main.rs").write_text(f"//! {bin_name}: Rust port of cmd/{bin_name} (P0 skeleton).\n\nfn main() {{}}\n")

print("crates:", len(LIBS), "libs +", len(BINS), "bins")
