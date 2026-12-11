#!/usr/bin/env python3
import json
import urllib.request
from datetime import datetime, timezone

OLLAMA_ENDPOINT = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen2.5-coder:7b"

def format_kernel_event(pid: int, uid: int, comm: str, binary_path: str) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sensor": "tracepoint/syscalls/sys_enter_execve",
        "actor": {"pid": pid, "uid": uid, "comm": comm},
        "target": {"binary": binary_path},
        "risk_flags": [
            flag for flag, cond in [
                ("ROOT_EXECUTION", uid == 0),
                ("TMP_BINARY", binary_path.startswith(("/tmp/", "/dev/shm/"))),
                ("SHELL_SPAWN", binary_path.endswith(("/sh", "/bash", "/dash")))
            ] if cond
        ]
    }

def query_local_oracle(ir_payload: dict) -> str:
    prompt = (
        "You are QCA Kernel Oracle. Analyze this Linux syscall IR event for anomalous behavior. Be concise.\n"
        f"EVENT_IR: {json.dumps(ir_payload)}"
    )
    req_data = json.dumps({"model": MODEL_NAME, "prompt": prompt, "stream": False}).encode("utf-8")
    req = urllib.request.Request(OLLAMA_ENDPOINT, data=req_data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8")).get("response", "").strip()
    except Exception as e:
        return f"[ORACLE_OFFLINE] Logged locally: {e}"

if __name__ == "__main__":
    sample_ir = format_kernel_event(pid=4192, uid=0, comm="nginx", binary_path="/tmp/.x11-unix/payload")
    print("[SENTINEL IR]:", json.dumps(sample_ir, indent=2))
    print("[ORACLE VERDICT]:", query_local_oracle(sample_ir))