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

def validate_compose(path: str, pwn_net_name: str, control_service: str | None) -> None:
    text = read_text(path)
    pwn_net = network_block(text, pwn_net_name)
    record(
        f"{path}:network:{pwn_net_name}_internal",
        bool(re.search(r"(?m)^\s*internal:\s*true\s*$", pwn_net)),
        "static",
        f"Network {pwn_net_name} must declare internal: true",
    )

    pwn_svc = service_block(text, "jedi-pwn-worker")
    record(
        f"{path}:pwn:profile_gated",
        bool(re.search(r'(?m)^\s*profiles:\s*\[\s*"pwn"\s*\]', pwn_svc)),
        "static",
        "jedi-pwn-worker must stay gated behind compose profile pwn",
    )
    record(
        f"{path}:pwn:isolated_network_only",
        (pwn_net_name in pwn_svc) and ("jedi-net" not in pwn_svc) and ("jedi_net" not in pwn_svc) and ("firecrawl" not in pwn_svc),
        "static",
        f"jedi-pwn-worker must only join {pwn_net_name}",
    )
    record(
        f"{path}:pwn:no_published_ports",
        not re.search(r"(?m)^\s*ports:\s*$", pwn_svc),
        "static",
        "jedi-pwn-worker must not publish host ports",
    )
    record(
        f"{path}:pwn:read_only_rootfs",
        bool(re.search(r"(?m)^\s*read_only:\s*true\s*$", pwn_svc)),
        "static",
        "jedi-pwn-worker must run with read_only: true",
    )
    record(
        f"{path}:pwn:cap_drop_all",
        bool(re.search(r"(?m)^\s*cap_drop:\s*\n\s*-\s*ALL\s*$", pwn_svc)),
        "static",
        "jedi-pwn-worker must drop ALL capabilities",
    )
    cap_add_match = re.search(r"(?ms)^\s*cap_add:\s*\n((?:\s*-\s*[A-Z0-9_]+\s*\n?)+)", pwn_svc)
    caps = re.findall(r"-\s*([A-Z0-9_]+)", cap_add_match.group(1)) if cap_add_match else []
    record(
        f"{path}:pwn:cap_add_sys_ptrace_only",
        caps == ["SYS_PTRACE"],
        "static",
        f"jedi-pwn-worker cap_add must be exactly [SYS_PTRACE], got {caps}",
    )
    record(
        f"{path}:pwn:no_new_privileges",
        "no-new-privileges:true" in pwn_svc,
        "static",
        "jedi-pwn-worker must set no-new-privileges:true",
    )
    record(
        f"{path}:pwn:resource_limits",
        all(k in pwn_svc for k in ("cpus:", "mem_limit:", "pids_limit:", "ulimits:")),
        "static",
        "jedi-pwn-worker must declare cpus, mem_limit, pids_limit, and ulimits",
    )
    tmpfs_lines = re.findall(r"(?m)^\s*-\s*/(?:tmp|var/tmp|home/jedi):.*$", pwn_svc)
    record(
        f"{path}:pwn:tmpfs_nosuid_nodev",
        len(tmpfs_lines) >= 2 and all(("nosuid" in line and "nodev" in line) for line in tmpfs_lines),
        "static",
        f"Found {len(tmpfs_lines)} bounded tmpfs mounts; all must include nosuid,nodev",
    )
    record(
        f"{path}:pwn:required_worker_token",
        bool(re.search(r'JEDI_WORKER_TOKEN:\s*"\$\{JEDI_WORKER_TOKEN:\?', pwn_svc)),
        "static",
        "jedi-pwn-worker must require a non-empty JEDI_WORKER_TOKEN",
    )

    if control_service:
        ctrl_svc = service_block(text, control_service)
        record(
            f"{path}:control:wires_pwn_exec_flag",
            "JEDI_PWN_NATIVE_EXEC" in ctrl_svc and "JEDI_ALLOWED_REMOTE_HOSTS" in ctrl_svc,
            "static",
            f"{control_service} must wire JEDI_PWN_NATIVE_EXEC and JEDI_ALLOWED_REMOTE_HOSTS",
        )

    for svc_name in ("firecrawl", "playwright-service", "firecrawl-redis"):
        svc = service_block(text, svc_name)
        record(
            f"{path}:{svc_name}:hardened",
            bool(re.search(r"(?m)^\s*cap_drop:\s*\n\s*-\s*ALL\s*$", svc))
            and ("no-new-privileges:true" in svc)
            and all(k in svc for k in ("cpus:", "mem_limit:", "pids_limit:")),
            "static",
            f"{svc_name} must declare cap_drop ALL, no-new-privileges, cpus, mem_limit, pids_limit",
        )

# Static validation across Compose files and Dockerfiles
validate_compose("docker-compose.yml", "pwn-control", "jedi-control")
validate_compose("worker/docker-compose.yml", "pwn_net", None)

dockerfile_text = read_text("Dockerfile")
record(
    "Dockerfile:non_root_user",
    bool(re.search(r"(?m)^USER\s+jedi\s*$", dockerfile_text)),
    "static",
    "Control plane image must run as non-root USER jedi",
)

pwn_df_text = read_text("worker/Dockerfile.pwn")
record(
    "worker/Dockerfile.pwn:non_root_user",
    bool(re.search(r"(?m)^USER\s+jedi\s*$", pwn_df_text)),
    "static",
    "Pwn worker image must run as non-root USER jedi",
)
record(
    "worker/Dockerfile.pwn:ghidra_sha256_mandatory",
    ("ARG GHIDRA_SHA256" in pwn_df_text)
    and ('if [ -z "$GHIDRA_SHA256" ]' in pwn_df_text)
    and ("sha256sum -c -" in pwn_df_text),
    "static",
    "Pwn worker image must enforce mandatory GHIDRA_SHA256 verification",
)
record(
    "worker/Dockerfile.pwn:pinned_python_tools",
    all(pin in pwn_df_text for pin in ("pwntools==", "ROPGadget==", "ropper==", "z3-solver==", "angr==")),
    "static",
    "Pwn worker Python toolchain dependencies must be version-pinned",
)
record(
    "worker/Dockerfile.pwn:healthcheck",
    bool(re.search(r"(?m)^HEALTHCHECK\s+", pwn_df_text)),
    "static",
    "Pwn worker image must define a HEALTHCHECK",
)

# Live Docker checks (only when not --static-only)
def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)

if static_only:
    skip("docker:compose_config", "live", "Skipped due to --static-only")
    skip("docker:pwn_container_runtime", "live", "Skipped due to --static-only")
else:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        record("docker:available", False, "live", "docker binary not found; run with --static-only or install Docker")
    else:
        dummy_env = os.environ.copy()
        dummy_env.setdefault("JEDI_WORKER_TOKEN", "isolation-check-placeholder-token")
        cfg = run_cmd([docker_bin, "compose", "--profile", "pwn", "config", "--quiet"], env=dummy_env)
        record(
            "docker:compose_config_pwn",
            cfg.returncode == 0,
            "live",
            "docker compose --profile pwn config --quiet succeeded" if cfg.returncode == 0 else cfg.stderr.strip()[:300],
        )

        inspect = run_cmd([docker_bin, "inspect", "jedi-pwn-worker"])
        if inspect.returncode != 0:
            record(
                "docker:pwn_container_running",
                False,
                "live",
                "Container jedi-pwn-worker is not running. Start it with: JEDI_PWN_NATIVE_EXEC=true docker compose --profile pwn up -d --build",
            )
        else:
            info = json.loads(inspect.stdout)[0]
            host_cfg = info.get("HostConfig", {})
            state = info.get("State", {})
            record("docker:pwn_container_running", bool(state.get("Running")), "live", f"Running={state.get('Running')}")
            record("docker:pwn_readonly_rootfs", bool(host_cfg.get("ReadonlyRootfs")), "live", f"ReadonlyRootfs={host_cfg.get('ReadonlyRootfs')}")
            cap_drop = host_cfg.get("CapDrop") or []
            record("docker:pwn_cap_drop_all", "ALL" in cap_drop, "live", f"CapDrop={cap_drop}")
            sec_opt = host_cfg.get("SecurityOpt") or []
            record("docker:pwn_no_new_privs", any("no-new-privileges" in opt for opt in sec_opt), "live", f"SecurityOpt={sec_opt}")

            uid_res = run_cmd([docker_bin, "exec", "jedi-pwn-worker", "id", "-u"])
            uid_val = uid_res.stdout.strip()
            record("docker:pwn_non_root_uid", uid_res.returncode == 0 and uid_val != "0", "live", f"uid={uid_val}")

            egress_res = run_cmd([
                docker_bin, "exec", "jedi-pwn-worker", "node", "-e",
                "const net=require('net');const s=net.connect({host:'1.1.1.1',port:443});"
                "s.setTimeout(1500);"
                "s.on('connect',()=>{console.log('CONNECTED');process.exit(1);});"
                "s.on('error',()=>{console.log('BLOCKED');process.exit(0);});"
                "s.on('timeout',()=>{console.log('BLOCKED_TIMEOUT');process.exit(0);});"
            ])
            record(
                "docker:pwn_no_internet_egress",
                egress_res.returncode == 0,
                "live",
                egress_res.stdout.strip() or egress_res.stderr.strip()[:200],
            )

            firecrawl_res = run_cmd([
                docker_bin, "exec", "jedi-pwn-worker", "node", "-e",
                "const net=require('net');const s=net.connect({host:'firecrawl',port:3002});"
                "s.setTimeout(1500);"
                "s.on('connect',()=>{console.log('REACHABLE');process.exit(1);});"
                "s.on('error',()=>{console.log('ISOLATED');process.exit(0);});"
                "s.on('timeout',()=>{console.log('ISOLATED_TIMEOUT');process.exit(0);});"
            ])
            record(
                "docker:pwn_no_firecrawl_access",
                firecrawl_res.returncode == 0,
                "live",
                firecrawl_res.stdout.strip() or firecrawl_res.stderr.strip()[:200],
            )

            redis_res = run_cmd([
                docker_bin, "exec", "jedi-pwn-worker", "node", "-e",
                "const net=require('net');const s=net.connect({host:'firecrawl-redis',port:6379});"
                "s.setTimeout(1500);"
                "s.on('connect',()=>{console.log('REACHABLE');process.exit(1);});"
                "s.on('error',()=>{console.log('ISOLATED');process.exit(0);});"
                "s.on('timeout',()=>{console.log('ISOLATED_TIMEOUT');process.exit(0);});"
            ])
            record(
                "docker:pwn_no_redis_access",
                redis_res.returncode == 0,
                "live",
                redis_res.stdout.strip() or redis_res.stderr.strip()[:200],
            )

            ro_res = run_cmd([
                docker_bin, "exec", "jedi-pwn-worker", "sh", "-c",
                "touch /opt/jedi-worker/.write-test 2>/dev/null && echo WRITABLE || echo READONLY"
            ])
            record(
                "docker:pwn_rootfs_immutable",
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
