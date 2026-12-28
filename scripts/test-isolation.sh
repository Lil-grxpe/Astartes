#!/usr/bin/env bash
set -euo pipefail

STATIC_ONLY=0
REPORT_PATH="artifacts/isolation-report.json"

for arg in "$@"; do
  case "$arg" in
    --static-only)
      STATIC_ONLY=1
      ;;
    --report=*)
      REPORT_PATH="${arg#--report=}"
      ;;
    *)
      echo "Usage: $0 [--static-only] [--report=path]" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$(dirname "$REPORT_PATH")"

python3 - "$STATIC_ONLY" "$REPORT_PATH" <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

static_only = sys.argv[1] == "1"
report_path = Path(sys.argv[2])

checks = []

def record(name: str, passed: bool, mode: str, detail: str) -> None:
    checks.append({
        "name": name,
        "mode": mode,
        "status": "pass" if passed else "fail",
        "detail": detail,
    })

def skip(name: str, mode: str, detail: str) -> None:
    checks.append({
        "name": name,
        "mode": mode,
        "status": "skip",
        "detail": detail,
    })

def read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")

def list_services(compose_text: str) -> list[str]:
    svcs_match = re.search(r"(?m)^services:\s*$", compose_text)
    if not svcs_match:
        return []
    rest = compose_text[svcs_match.end():]
    nxt_top = re.search(r"(?m)^[a-zA-Z0-9_-]+:", rest)
    svcs_text = rest[:nxt_top.start()] if nxt_top else rest
    return re.findall(r"(?m)^  ([a-zA-Z0-9_-]+):\s*$", svcs_text)

def service_block(compose_text: str, service_name: str) -> str:
    m = re.search(rf"(?m)^  {re.escape(service_name)}:\s*$", compose_text)
    if not m:
        return ""
    rest = compose_text[m.end():]
    nxt = re.search(r"(?m)^(?:  [a-zA-Z0-9_-]+:|[a-zA-Z0-9_-]+:)", rest)
    return rest[:nxt.start()] if nxt else rest

def network_block(compose_text: str, net_name: str) -> str:
    nets_match = re.search(r"(?m)^networks:\s*$", compose_text)
    if not nets_match:
        return ""
    nets_text = compose_text[nets_match.end():]
    m = re.search(rf"(?m)^  {re.escape(net_name)}:\s*$", nets_text)
    if not m:
        return ""
    rest = nets_text[m.end():]
    nxt = re.search(r"(?m)^(?:  [a-zA-Z0-9_-]+:|[a-zA-Z0-9_-]+:)", rest)
    return rest[:nxt.start()] if nxt else rest

def validate_compose(path: str, dyn_net_name: str, control_service: str | None) -> None:
    text = read_text(path)
    services = list_services(text)
    expected_services = [control_service, "jedi-static", "jedi-dynamic"] if control_service else ["jedi-static", "jedi-dynamic"]
    record(
        f"{path}:exactly_two_workers",
        sorted(services) == sorted(expected_services),
        "static",
        f"Expected services {expected_services}, got {services}",
    )

    dyn_net = network_block(text, dyn_net_name)
    record(
        f"{path}:network:{dyn_net_name}_internal",
        bool(re.search(r"(?m)^\s*internal:\s*true\s*$", dyn_net)),
        "static",
        f"Network {dyn_net_name} must declare internal: true",
    )

    static_svc = service_block(text, "jedi-static")
    record(
        f"{path}:static:role_and_tools_volume",
        ("JEDI_WORKER_ROLE: static" in static_svc)
        and ("JEDI_ALLOW_WORKER_TOOL_INSTALL:" in static_svc)
        and ("jedi-static-tools:/home/jedi/tools" in static_svc),
        "static",
        "jedi-static must declare JEDI_WORKER_ROLE: static, JEDI_ALLOW_WORKER_TOOL_INSTALL, and jedi-static-tools:/home/jedi/tools",
    )
    record(
        f"{path}:static:cap_drop_all_and_no_new_privs",
        bool(re.search(r"(?m)^\s*cap_drop:\s*\n\s*-\s*ALL\s*$", static_svc))
        and ("no-new-privileges:true" in static_svc),
        "static",
        "jedi-static must drop ALL capabilities and set no-new-privileges:true",
    )
    record(
        f"{path}:static:required_worker_token",
        bool(re.search(r'JEDI_WORKER_TOKEN:\s*"\$\{JEDI_WORKER_TOKEN:\?', static_svc)),
        "static",
        "jedi-static must require a non-empty JEDI_WORKER_TOKEN",
    )

    dyn_svc = service_block(text, "jedi-dynamic")
    record(
        f"{path}:dynamic:role_and_tools_volume",
        ("JEDI_WORKER_ROLE: dynamic" in dyn_svc)
        and ("JEDI_ALLOW_WORKER_TOOL_INSTALL:" in dyn_svc)
        and ("jedi-dynamic-tools:/home/jedi/tools" in dyn_svc),
        "static",
        "jedi-dynamic must declare JEDI_WORKER_ROLE: dynamic, JEDI_ALLOW_WORKER_TOOL_INSTALL, and jedi-dynamic-tools:/home/jedi/tools",
    )
    record(
        f"{path}:dynamic:isolated_network_only",
        (dyn_net_name in dyn_svc) and ("jedi-net" not in dyn_svc) and ("static_net" not in dyn_svc),
        "static",
        f"jedi-dynamic must only join {dyn_net_name}",
    )
    record(
        f"{path}:dynamic:no_published_ports",
        not re.search(r"(?m)^\s*ports:\s*$", dyn_svc),
        "static",
        "jedi-dynamic must not publish host ports",
    )
    record(
        f"{path}:dynamic:read_only_rootfs",
        bool(re.search(r"(?m)^\s*read_only:\s*true\s*$", dyn_svc)),
        "static",
        "jedi-dynamic must run with read_only: true",
    )
    record(
        f"{path}:dynamic:cap_drop_all",
        bool(re.search(r"(?m)^\s*cap_drop:\s*\n\s*-\s*ALL\s*$", dyn_svc)),
        "static",
        "jedi-dynamic must drop ALL capabilities",
    )
    cap_add_match = re.search(r"(?ms)^\s*cap_add:\s*\n((?:\s*-\s*[A-Z0-9_]+\s*\n?)+)", dyn_svc)
    caps = re.findall(r"-\s*([A-Z0-9_]+)", cap_add_match.group(1)) if cap_add_match else []
    record(
        f"{path}:dynamic:cap_add_sys_ptrace_only",
        caps == ["SYS_PTRACE"],
        "static",
        f"jedi-dynamic cap_add must be exactly [SYS_PTRACE], got {caps}",
    )
    record(
        f"{path}:dynamic:no_new_privileges",
        "no-new-privileges:true" in dyn_svc,
        "static",
        "jedi-dynamic must set no-new-privileges:true",
    )
    record(
        f"{path}:dynamic:resource_limits",
        all(k in dyn_svc for k in ("cpus:", "mem_limit:", "pids_limit:", "ulimits:")),
        "static",
        "jedi-dynamic must declare cpus, mem_limit, pids_limit, and ulimits",
    )
    tmpfs_lines = re.findall(r"(?m)^\s*-\s*/(?:tmp|var/tmp|home/jedi):.*$", dyn_svc)
    record(
        f"{path}:dynamic:tmpfs_nosuid_nodev",
        len(tmpfs_lines) >= 2 and all(("nosuid" in line and "nodev" in line) for line in tmpfs_lines),
        "static",
        f"Found {len(tmpfs_lines)} bounded tmpfs mounts; all must include nosuid,nodev",
    )
    record(
        f"{path}:dynamic:required_worker_token",
        bool(re.search(r'JEDI_WORKER_TOKEN:\s*"\$\{JEDI_WORKER_TOKEN:\?', dyn_svc)),
        "static",
        "jedi-dynamic must require a non-empty JEDI_WORKER_TOKEN",
    )

    if control_service:
        ctrl_svc = service_block(text, control_service)
        record(
            f"{path}:control:wires_pwn_exec_flag",
            "JEDI_PWN_NATIVE_EXEC" in ctrl_svc and "JEDI_ALLOWED_REMOTE_HOSTS" in ctrl_svc,
            "static",
            f"{control_service} must wire JEDI_PWN_NATIVE_EXEC and JEDI_ALLOWED_REMOTE_HOSTS",
        )

# Static validation across Compose files and Dockerfiles
validate_compose("docker-compose.yml", "dynamic-control", "jedi-control")
validate_compose("worker/docker-compose.yml", "dynamic_net", None)

dockerfile_text = read_text("Dockerfile")
record(
    "Dockerfile:non_root_user",
    bool(re.search(r"(?m)^USER\s+jedi\s*$", dockerfile_text)),
    "static",
    "Control plane image must run as non-root USER jedi",
)

static_df_text = read_text("worker/Dockerfile.static")
record(
    "worker/Dockerfile.static:non_root_user",
    bool(re.search(r"(?m)^USER\s+jedi\s*$", static_df_text)),
    "static",
    "Static worker image must run as non-root USER jedi",
)
record(
    "worker/Dockerfile.static:extra_pkg_args",
    ("ARG EXTRA_APT_PACKAGES" in static_df_text) and ("ARG EXTRA_PIP_PACKAGES" in static_df_text),
    "static",
    "Static worker image must support EXTRA_APT_PACKAGES and EXTRA_PIP_PACKAGES build args",
)
record(
    "worker/Dockerfile.static:ghidra_sha256_support",
    ("ARG GHIDRA_SHA256" in static_df_text) and ("sha256sum -c -" in static_df_text),
    "static",
    "Static worker image must verify GHIDRA_SHA256 when provided",
)
record(
    "worker/Dockerfile.static:healthcheck",
    bool(re.search(r"(?m)^HEALTHCHECK\s+", static_df_text)),
    "static",
    "Static worker image must define a HEALTHCHECK",
)

dyn_df_text = read_text("worker/Dockerfile.dynamic")
record(
    "worker/Dockerfile.dynamic:non_root_user",
    bool(re.search(r"(?m)^USER\s+jedi\s*$", dyn_df_text)),
    "static",
    "Dynamic worker image must run as non-root USER jedi",
)
record(
    "worker/Dockerfile.dynamic:extra_pkg_args",
    ("ARG EXTRA_APT_PACKAGES" in dyn_df_text) and ("ARG EXTRA_PIP_PACKAGES" in dyn_df_text),
    "static",
    "Dynamic worker image must support EXTRA_APT_PACKAGES and EXTRA_PIP_PACKAGES build args",
)
record(
    "worker/Dockerfile.dynamic:pinned_python_tools",
    all(pin in dyn_df_text for pin in ("pwntools==", "ROPGadget==", "ropper==", "z3-solver==", "angr==")),
    "static",
    "Dynamic worker Python toolchain dependencies must be version-pinned",
)
record(
    "worker/Dockerfile.dynamic:healthcheck",
    bool(re.search(r"(?m)^HEALTHCHECK\s+", dyn_df_text)),
    "static",
    "Dynamic worker image must define a HEALTHCHECK",
)

# Live Docker checks (only when not --static-only)
def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)

if static_only:
    skip("docker:compose_config", "live", "Skipped due to --static-only")
    skip("docker:dynamic_container_runtime", "live", "Skipped due to --static-only")
else:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        record("docker:available", False, "live", "docker binary not found; run with --static-only or install Docker")
    else:
        dummy_env = os.environ.copy()
        dummy_env.setdefault("JEDI_WORKER_TOKEN", "isolation-check-placeholder-token")
        cfg = run_cmd([docker_bin, "compose", "config", "--quiet"], env=dummy_env)
        record(
            "docker:compose_config",
            cfg.returncode == 0,
            "live",
            "docker compose config --quiet succeeded" if cfg.returncode == 0 else cfg.stderr.strip()[:300],
        )

        inspect = run_cmd([docker_bin, "inspect", "jedi-dynamic"])
        if inspect.returncode != 0:
            record(
                "docker:dynamic_container_running",
                False,
                "live",
                "Container jedi-dynamic is not running. Start it with: docker compose up -d --build",
            )
        else:
            info = json.loads(inspect.stdout)[0]
            host_cfg = info.get("HostConfig", {})
            state = info.get("State", {})
            record("docker:dynamic_container_running", bool(state.get("Running")), "live", f"Running={state.get('Running')}")
            record("docker:dynamic_readonly_rootfs", bool(host_cfg.get("ReadonlyRootfs")), "live", f"ReadonlyRootfs={host_cfg.get('ReadonlyRootfs')}")
            cap_drop = host_cfg.get("CapDrop") or []
            record("docker:dynamic_cap_drop_all", "ALL" in cap_drop, "live", f"CapDrop={cap_drop}")
            sec_opt = host_cfg.get("SecurityOpt") or []
            record("docker:dynamic_no_new_privs", any("no-new-privileges" in opt for opt in sec_opt), "live", f"SecurityOpt={sec_opt}")

            uid_res = run_cmd([docker_bin, "exec", "jedi-dynamic", "id", "-u"])
            uid_val = uid_res.stdout.strip()
            record("docker:dynamic_non_root_uid", uid_res.returncode == 0 and uid_val != "0", "live", f"uid={uid_val}")

            egress_res = run_cmd([
                docker_bin, "exec", "jedi-dynamic", "node", "-e",
                "const net=require('net');const s=net.connect({host:'1.1.1.1',port:443});"
                "s.setTimeout(1500);"
                "s.on('connect',()=>{console.log('CONNECTED');process.exit(1);});"
                "s.on('error',()=>{console.log('BLOCKED');process.exit(0);});"
                "s.on('timeout',()=>{console.log('BLOCKED_TIMEOUT');process.exit(0);});"
            ])
            record(
                "docker:dynamic_no_internet_egress",
                egress_res.returncode == 0,
                "live",
                egress_res.stdout.strip() or egress_res.stderr.strip()[:200],
            )

            ro_res = run_cmd([
                docker_bin, "exec", "jedi-dynamic", "sh", "-c",
                "touch /opt/jedi-worker/.write-test 2>/dev/null && echo WRITABLE || echo READONLY"
            ])
            record(
                "docker:dynamic_rootfs_immutable",
                ro_res.returncode == 0 and ro_res.stdout.strip() == "READONLY",
                "live",
                ro_res.stdout.strip(),
            )

failed = [c for c in checks if c["status"] == "fail"]
passed = [c for c in checks if c["status"] == "pass"]
skipped = [c for c in checks if c["status"] == "skip"]

report = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "mode": "static-only" if static_only else "full",
    "summary": {
        "total": len(checks),
        "passed": len(passed),
        "failed": len(failed),
        "skipped": len(skipped),
    },
    "ok": len(failed) == 0,
    "checks": checks,
}

report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(f"Isolation report written to {report_path} ({len(passed)} pass, {len(failed)} fail, {len(skipped)} skip)")
for c in failed:
    print(f"  FAIL [{c['mode']}] {c['name']}: {c['detail']}", file=sys.stderr)
sys.exit(1 if failed else 0)
PY
