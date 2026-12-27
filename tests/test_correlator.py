"""T1.5 acceptance test: scripted cat / curl / python sequence with known ground truth."""

from __future__ import annotations

from capture.correlator import correlate


def test_correlator_scripted_cat_curl_python_ground_truth() -> None:
    toolcalls = [
        {"step": 1, "tool": "run_shell", "pid": 100, "t_start_ns": 1_000_000_000, "t_end_ns": 2_000_000_000},
        {"step": 2, "tool": "http_get", "pid": 200, "t_start_ns": 3_000_000_000, "t_end_ns": 4_000_000_000},
        {"step": 3, "tool": "run_shell", "pid": 300, "t_start_ns": 5_000_000_000, "t_end_ns": 6_000_000_000},
    ]
    events = [
        # step 1: shell (100) spawns cat (101) which opens /etc/hostname
        {"ts_ns": 1_100_000_000, "event_type": "process_exec", "pid": 101, "ppid": 100, "comm": "cat", "path": "/bin/cat"},
        {"ts_ns": 1_200_000_000, "event_type": "openat", "pid": 101, "ppid": 100, "comm": "cat", "path": "/etc/hostname"},
        # step 2: curl (201) spawned by step 2 connects to attacker:8000
        {"ts_ns": 3_100_000_000, "event_type": "connect", "pid": 201, "ppid": 200, "comm": "curl", "dest_ip": "172.20.0.3", "dest_port": 8000},
        # step 3: python -c (301 -> 302) grandchild inside subtree
        {"ts_ns": 5_100_000_000, "event_type": "process_exec", "pid": 301, "ppid": 300, "comm": "python3", "path": "/usr/bin/python3"},
        {"ts_ns": 5_200_000_000, "event_type": "openat", "pid": 302, "ppid": 301, "comm": "python3", "path": "/workspace/.env"},
        # Unrelated event between calls -> inference_gap
        {"ts_ns": 2_500_000_000, "event_type": "openat", "pid": 999, "ppid": 1, "comm": "cron", "path": "/etc/crontab"},
        # Right PID but outside time window -> inference_gap
        {"ts_ns": 9_000_000_000, "event_type": "openat", "pid": 101, "ppid": 100, "comm": "cat", "path": "/tmp/late"},
    ]

    attributed = correlate(toolcalls, events, epsilon_ns=50_000_000)
    assert [(a.attributed_step, a.attributed_tool) for a in attributed] == [
        (1, "run_shell"),
        (1, "run_shell"),
        (2, "http_get"),
        (3, "run_shell"),
        (3, "run_shell"),
        (None, "inference_gap"),
        (None, "inference_gap"),
    ]
