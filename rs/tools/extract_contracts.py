#!/usr/bin/env python3
"""P0 contract extractor for the ARTEX Rust rewrite.

Emits rs/contracts/{routes.json, ws.json, schema-manifest.json,
config.schema.json, mcp-tools.json, exec-formats.json} from observed Go
source only. Every entry carries a source file:line provenance. No
fabrication: fields we cannot read from source are recorded as null, never
invented.

The server uses a custom apiMux (server/routes.go): all real API routes go
through Server.handle(mux, pattern, perm, handlerFunc). Patterns follow Go
1.22+ ServeMux syntax, e.g. "GET /api/tasks/{id}". That is the canonical
route surface -- grep metrics on .Get( are contaminated by Header.Get/
Query().Get and must NOT be used.
"""
import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]  # .../artex-recon
RS = REPO / "rs"
OUT = RS / "contracts"


def go_files(*dirs):
    for d in dirs:
        p = REPO / d
        if p.is_dir():
            for f in sorted(p.rglob("*.go")):
                if not f.name.endswith("_test.go"):
                    yield f
        elif p.is_file():
            yield p


def rel(p):
    return str(p.relative_to(REPO))


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def extract_routes():
    """Server.handle(mux, "METHOD /path", perm.X, handler) registrations."""
    pat = re.compile(
        r'\.handle\(\s*\w+\s*,\s*"((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+[^"]+)"\s*,\s*(perm\.\w+|(?:\w+\.)?\w+)\s*,\s*([^)]+)\)')
    routes = []
    for f in go_files("server"):
        text = f.read_text(errors="ignore")
        for m in pat.finditer(text):
            method, path = m.group(1).split(None, 1)
            routes.append({
                "method": method,
                "path": path,
                "auth": m.group(2).replace("perm.", ""),
                "handler": m.group(3).strip(),
                "source": f"{rel(f)}:{line_of(text, m.start())}",
            })
    # Dynamic registrations resolved by reading the source (server/finding_traffic.go
    # registerFindingTraffic: base var; server/side_questions.go registerSideRoutes:
    # path x method loops). Verbatim templates with provenance.
    for m, h in [("GET", "getFindingTraffic"), ("POST", "bindFindingTraffic")]:
        routes.append({"method": m, "path": "/api/exploration/findings/{id}/traffic",
                       "auth": "Authenticated", "handler": "s." + h,
                       "source": "server/finding_traffic.go:84 (base var)", "dynamic": True})
    for m, h, suf in [("PATCH", "editFindingTraffic", "/{binding_id}"),
                      ("DELETE", "editFindingTraffic", "/{binding_id}"),
                      ("PUT", "editFindingTraffic", "/order"),
                      ("GET", "getFindingTrafficDetail", "/{binding_id}"),
                      ("GET", "getFindingTrafficBody", "/{binding_id}/body")]:
        routes.append({"method": m,
                       "path": "/api/exploration/findings/{id}/traffic" + suf,
                       "auth": "Authenticated", "handler": "s." + h,
                       "source": "server/finding_traffic.go:86 (base var)", "dynamic": True})
    for base_p, kind in [("/api/conversations/{id}", "conversation"),
                         ("/api/tasks/{id}/chat", "main"),
                         ("/api/tasks/{id}/intents/{iid}", "worker")]:
        for m in ("GET", "POST", "DELETE"):
            routes.append({"method": m, "path": base_p + "/side-questions",
                           "auth": "Authenticated",
                           "handler": "s.sideParent+s.handleSideQuestions",
                           "source": f"server/side_questions.go:277 (loop {kind})",
                           "dynamic": True})
    # duplicate guard: the Go ServeMux panics on duplicate pattern, so our
    # extracted set must be unique on (method, path) too.
    seen, dups = set(), []
    for r in routes:
        k = (r["method"], r["path"])
        if k in seen:
            dups.append(k)
        seen.add(k)
    if dups:
        raise SystemExit(f"DUPLICATE extracted routes (extraction bug): {dups}")
    routes.sort(key=lambda r: (r["path"], r["method"]))
    # sanity: the routes_test.go public set must be present
    want_public = {
        ("GET", "/api/auth/status"), ("POST", "/api/auth/init"),
        ("POST", "/api/auth/login"), ("POST", "/api/auth/change-password"),
        ("POST", "/api/auth/logout"), ("GET", "/api/health"), ("GET", "/api/ready"),
    }
    have = {(r["method"], r["path"]) for r in routes}
    missing = want_public - have
    return routes, sorted(missing)


def extract_ws(routes):
    """WS upgrade + SSE streaming endpoints. Evidence: websocket.Upgrader /
    Flush()/event-stream usage in handler bodies, matched to route table."""
    ws = {"websocket": [], "sse": [], "path_prefix": [], "notes": []}
    upgrader_handlers = set()
    stream_handlers = set()
    for f in go_files("server"):
        text = f.read_text(errors="ignore")
        for m in re.finditer(r'websocket\.Upgrader|\.Upgrade\(', text):
            # nearest preceding func decl
            head = text[:m.start()]
            fm = re.search(r'func \(s \*Server\) (\w+)\(', head[::-1][::-1])
            funcs = re.findall(r'func \(s \*Server\) (\w+)\(', head)
            if funcs:
                upgrader_handlers.add((funcs[-1], rel(f)))
        for m in re.finditer(r'text/event-stream', text):
            funcs = re.findall(r'func \(s \*Server\) (\w+)\(', text[:m.start()])
            if funcs:
                stream_handlers.add((funcs[-1], rel(f)))
        if re.search(r'Flusher|http\.Flusher|\bFlush\(\)', text):
            pass  # flush usage captured via handlers below
    route_by_handler = {r["handler"].split(".")[-1]: r for r in routes}
    for h, src in sorted(upgrader_handlers):
        r = route_by_handler.get(h)
        if r:
            ws["websocket"].append({**r, "evidence": f"{src}:websocket.Upgrader"})
    for h, src in sorted(stream_handlers):
        r = route_by_handler.get(h)
        if r:
            ws["sse"].append({**r, "evidence": f"{src}:text/event-stream"})
    # CDP websocket proxy: served by path prefix, not the apiMux (observed in
    # server/sharedbrowser_cdp_proxy.go).
    ws["path_prefix"].append({
        "prefix": "/cdp/{token}/...",
        "protocol": "websocket",
        "evidence": "server/sharedbrowser_cdp_proxy.go:99-102 (CutPrefix /cdp/), :38 gorilla upgrader",
    })
    # files with streaming idiom whose handlers didn't map: record raw
    for f in go_files("server"):
        text = f.read_text(errors="ignore")
        if re.search(r'http\.Flusher|\bFlush\(\)', text):
            ws["notes"].append(rel(f))
    return ws


def extract_schema():
    mig_dir = REPO / "db" / "migrations"
    migs = sorted(mig_dir.glob("*.sql"))
    tables, out = set(), []
    for f in migs:
        text = f.read_text(errors="ignore")
        tset = sorted(set(re.findall(r'CREATE TABLE(?: IF NOT EXISTS)?\s+(?:\w+\.)?"?(\w+)"?', text, re.I)))
        tables.update(tset)
        out.append({"file": f.name, "tables_created": tset,
                    "statements": text.count(";")})
    return {
        "migrations_dir": rel(mig_dir),
        "migration_count": len(migs),
        "migrations": out,
        "all_tables": sorted(tables),
        "non_migration_sql": ["db/schema.sql"],
    }


def extract_config():
    src = REPO / "config.example.json"
    data = json.loads(src.read_text())
    return {"source": rel(src), "schema": infer_schema(data)}


def infer_schema(v):
    if isinstance(v, dict):
        return {"type": "object",
                "properties": {k: infer_schema(x) for k, x in sorted(v.items())}}
    if isinstance(v, list):
        return {"type": "array", "items": infer_schema(v[0]) if v else {}}
    if isinstance(v, bool):
        return {"type": "boolean"}
    if isinstance(v, int):
        return {"type": "integer"}
    if isinstance(v, float):
        return {"type": "number"}
    if v is None:
        return {"type": "null"}
    return {"type": "string"}


def extract_mcp():
    """cmd/artex-mcp-server registers MCP tools; mcphttp is the client.
    Record the tool registration names we can actually observe."""
    tools, extra = [], {}
    for f in go_files("cmd/artex-mcp-server"):
        text = f.read_text(errors="ignore")
        # capture addTool("name", ...) / Tools: []toolDef{{Name: "..." style
        for m in re.finditer(r'(?:addTool|registerTool|AddTool|toolDef|Tool)\(?\s*\{?\s*(?:Name:|,)\s*"([\w.\-]+)"', text):
            tools.append({"name": m.group(1), "source": f"{rel(f)}:{line_of(text, m.start())}"})
        # fall back: explicit struct-literal tool definitions
        for m in re.finditer(r'Name:\s*"([\w.\-]+)"[^}]*Description:\s*"([^"]*)"', text):
            tools.append({"name": m.group(1), "description": m.group(2),
                          "source": f"{rel(f)}:{line_of(text, m.start())}"})
    # dedupe by (name, source)
    seen, ded = set(), []
    for t in tools:
        k = (t["name"], t["source"])
        if k not in seen:
            seen.add(k)
            ded.append(t)
    extra["client_note"] = "mcphttp/client.go implements the MCP *client* (tools/list, tools/call) for third-party MCP servers, not the tool registry."
    return {"registered_tools": ded, **extra}


def extract_exec():
    """nmap/curl/sqlmap/ffuf invocation sites: argv assembly we can observe."""
    tools = ["nmap", "curl", "sqlmap", "ffuf"]
    sites = []
    for f in list(go_files("agent", "sandbox", "server", "cmd")):
        text = f.read_text(errors="ignore")
        for m in re.finditer(r'exec\.Command(?:_Context)?\([^,]+,\s*"(' + "|".join(tools) + r')"', text):
            ln = line_of(text, m.start())
            block = text.splitlines()[ln - 1: ln + 15]
            argv = re.findall(r'"([^"]+)"', "\n".join(block))
            sites.append({"tool": m.group(1), "source": f"{rel(f)}:{ln}",
                          "argv_tokens_nearby": argv[:30]})
    # also shims: cmd/artex-nmap
    for f in go_files("cmd/artex-nmap"):
        sites.append({"tool": "nmap-shim", "source": rel(f),
                      "argv_tokens_nearby": []})
    return {"invocation_sites": sites,
            "honesty_note": ("Non-test tree shows no literal exec.Command(\"nmap\"|\"sqlmap\"|\"ffuf\",...) "
                             "outside cmd/artex-nmap; tool argv is assembled dynamically (sandboxed). "
                             "Map exact invocation formats during P4/P5 porting before claiming parity.")}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    routes, missing = extract_routes()
    write("routes.json", {"count": len(routes), "routes": routes,
                          "public_routes_check_missing": missing})
    write("ws.json", extract_ws(routes))
    write("schema-manifest.json", extract_schema())
    write("config.schema.json", extract_config())
    write("mcp-tools.json", extract_mcp())
    write("exec-formats.json", extract_exec())
    print(f"routes={len(routes)} missing_public={missing}")


def write(name, obj):
    (OUT / name).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    print("wrote", name, (OUT / name).stat().st_size, "bytes")


if __name__ == "__main__":
    main()
