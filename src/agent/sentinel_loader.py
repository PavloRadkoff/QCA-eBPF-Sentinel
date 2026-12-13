#!/usr/bin/env python3
"""
QCA-eBPF-Sentinel: Zero-Copy Ring Buffer Loader & Semantic Telemetry Filter.
Bridges Linux kernel eBPF probes with user-space anomaly detection via libbpf.
"""

import ctypes
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BPF_OBJ_PATH = Path("build/sentinel.bpf.o")
SUSPICIOUS_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
RECON_BINARIES = {"curl", "wget", "nc", "ncat", "socat", "nmap", "tcpdump", "strace"}

running = True


class SentinelEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("tgid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("timestamp_ns", ctypes.c_uint64),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 128),
    ]


RING_BUFFER_SAMPLE_FN = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
)


def load_libbpf() -> ctypes.CDLL:
    for lib_name in ("libbpf.so.1", "libbpf.so"):
        try:
            lib = ctypes.CDLL(lib_name)
            lib.bpf_object__open_file.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
            lib.bpf_object__open_file.restype = ctypes.c_void_p

            lib.bpf_object__load.argtypes = [ctypes.c_void_p]
            lib.bpf_object__load.restype = ctypes.c_int

            lib.bpf_object__find_program_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            lib.bpf_object__find_program_by_name.restype = ctypes.c_void_p

            lib.bpf_program__attach.argtypes = [ctypes.c_void_p]
            lib.bpf_program__attach.restype = ctypes.c_void_p

            lib.bpf_object__find_map_fd_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            lib.bpf_object__find_map_fd_by_name.restype = ctypes.c_int

            lib.ring_buffer__new.argtypes = [
                ctypes.c_int,
                RING_BUFFER_SAMPLE_FN,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            lib.ring_buffer__new.restype = ctypes.c_void_p

            lib.ring_buffer__poll.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.ring_buffer__poll.restype = ctypes.c_int

            lib.ring_buffer__free.argtypes = [ctypes.c_void_p]
            lib.bpf_link__destroy.argtypes = [ctypes.c_void_p]
            lib.bpf_object__close.argtypes = [ctypes.c_void_p]
            return lib
        except OSError:
            continue
    raise RuntimeError("libbpf.so not found. Install it via: sudo apt install libbpf-dev")


def classify_event(comm: str, filename: str, uid: int) -> tuple[str, str]:
    """Semantic compression: filter noise, surface high-signal anomalies."""
    if filename.startswith(SUSPICIOUS_PREFIXES):
        return "HIGH", "execution_from_volatile_tmpfs"
    base_bin = os.path.basename(filename)
    if base_bin in RECON_BINARIES:
        return "MEDIUM", "network_or_recon_utility_invoked"
    if uid == 0 and comm not in ("systemd", "cron", "sshd", "sudo"):
        return "INFO", "privileged_root_exec"
    return "LOW", "standard_process_exec"


def main() -> None:
    global running

    if os.geteuid() != 0:
        print("[ERROR] Root or CAP_BPF privileges required. Run with: sudo make run", file=sys.stderr)
        sys.exit(1)

    if not BPF_OBJ_PATH.exists():
        print(f"[ERROR] Compiled BPF object missing at {BPF_OBJ_PATH}. Run 'make' first.", file=sys.stderr)
        sys.exit(1)

    libbpf = load_libbpf()
    obj = libbpf.bpf_object__open_file(str(BPF_OBJ_PATH).encode("utf-8"), None)
    if not obj:
        raise RuntimeError("Failed to open BPF ELF object.")

    if libbpf.bpf_object__load(obj) != 0:
        libbpf.bpf_object__close(obj)
        raise RuntimeError("Kernel BPF verifier rejected the program or load failed.")

    prog = libbpf.bpf_object__find_program_by_name(obj, b"handle_execve")
    if not prog:
        libbpf.bpf_object__close(obj)
        raise RuntimeError("Program 'handle_execve' not found in BPF object.")

    link = libbpf.bpf_program__attach(prog)
    if not link:
        libbpf.bpf_object__close(obj)
        raise RuntimeError("Failed to attach tracepoint tp/syscalls/sys_enter_execve.")

    map_fd = libbpf.bpf_object__find_map_fd_by_name(obj, b"events")
    if map_fd < 0:
        libbpf.bpf_link__destroy(link)
        libbpf.bpf_object__close(obj)
        raise RuntimeError("Ring buffer map 'events' not found.")

    stats = {"total_events": 0, "suppressed_noise": 0, "alerts_emitted": 0}

    @RING_BUFFER_SAMPLE_FN
    def on_event(_ctx, data, _size):
        event = ctypes.cast(data, ctypes.POINTER(SentinelEvent)).contents
        comm = event.comm.decode("utf-8", errors="replace")
        filename = event.filename.decode("utf-8", errors="replace")

        stats["total_events"] += 1
        severity, reason = classify_event(comm, filename, event.uid)

        if severity == "LOW":
            stats["suppressed_noise"] += 1
            return 0

        stats["alerts_emitted"] += 1
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "severity": severity,
            "signal": reason,
            "pid": event.tgid,
            "uid": event.uid,
            "comm": comm,
            "binary": filename,
        }
        print(json.dumps(payload, ensure_ascii=False), flush=True)
        return 0

    rb = libbpf.ring_buffer__new(map_fd, on_event, None, None)
    if not rb:
        libbpf.bpf_link__destroy(link)
        libbpf.bpf_object__close(obj)
        raise RuntimeError("Failed to allocate eBPF Ring Buffer consumer.")

    def stop_handler(_sig, _frame):
        global running
        running = False

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    print("[SENTINEL] Kernel RingBuffer probe active on sys_enter_execve. Press Ctrl+C to stop.")
    last_heartbeat = time.monotonic()

    try:
        while running:
            libbpf.ring_buffer__poll(rb, 250)
            now = time.monotonic()
            if now - last_heartbeat >= 15.0:
                print(
                    json.dumps(
                        {
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "type": "semantic_heartbeat",
                            "metrics": stats,
                        }
                    ),
                    flush=True,
                )
                last_heartbeat = now
    finally:
        libbpf.ring_buffer__free(rb)
        libbpf.bpf_link__destroy(link)
        libbpf.bpf_object__close(obj)
        print(f"\n[SENTINEL] Detached cleanly. Summary: {json.dumps(stats)}")


if __name__ == "__main__":
    main()
