#!/usr/bin/env bash
set -euo pipefail

cargo build --locked --release -p metabase_rs-cli -p metabase_rs-parity
BIN="${CARGO_TARGET_DIR:-target}/release/metabase-rs"

echo "==> Benchmarking $BIN on parity fixtures (266 offline cases)"
START_NS=$(python3 -c 'import time; print(time.monotonic_ns())')
"$BIN" --version
CLI_END_NS=$(python3 -c 'import time; print(time.monotonic_ns())')
CLI_MS=$(( (CLI_END_NS - START_NS) / 1000000 ))
echo "CLI startup including timer overhead: ${CLI_MS} ms"

"${CARGO_TARGET_DIR:-target}/release/metabase_rs-parity" bench

echo "==> Benchmarking live HTTP server startup, cached query latency & Peak RSS"
python3 - "$BIN" <<'PYEOF'
import json, os, sqlite3, subprocess, sys, tempfile, time, urllib.request

bin_path = sys.argv[1]
with tempfile.TemporaryDirectory() as tmp:
    db_path = os.path.join(tmp, "bench.sqlite")
    meta_path = os.path.join(tmp, "meta.sqlite")
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE orders (id INTEGER PRIMARY KEY, country TEXT, status TEXT, revenue REAL, created_at TEXT);
        INSERT INTO orders VALUES
            (1, 'FR', 'paid', 200.0, '2025-01-15'),
            (2, 'US', 'paid', 350.0, '2025-02-10'),
            (3, 'DE', 'paid', 120.0, '2025-02-20'),
            (4, 'US', 'refunded', 80.0, '2025-03-01');
    """)
    conn.close()

    # Pre-initialize metadata DB once, then measure warm-DB production server startup
    def start_server():
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [bin_path, "serve", "--db", db_path, "--meta-db", meta_path, "--host", "127.0.0.1", "--port", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        banner = proc.stderr.readline()
        boot_ms = (time.perf_counter() - t0) * 1000.0
        port = int(banner.split("http://127.0.0.1:")[1].split()[0])
        return proc, port, boot_ms

    p1, port1, cold_init_ms = start_server()
    p1.terminate()
    p1.wait(timeout=5)

    proc, port, boot_ms = start_server()
    try:
        base = f"http://127.0.0.1:{port}"
        def post(path, payload, token=None):
            hdrs = {"Content-Type": "application/json"}
            if token:
                hdrs["X-Metabase-Session"] = token
            req = urllib.request.Request(
                base + path,
                data=json.dumps(payload).encode(),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                return resp.read(), dict(resp.headers)

        body, _ = post("/api/session", {"username": "admin@metabase.local", "password": "metabase"})
        token = json.loads(body)["id"]

        query = {
            "database": 1,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "breakout": [["field", "country"]],
                "aggregation": [["sum", ["field", "revenue"]]],
            },
        }
        # First call (cache MISS)
        t_miss0 = time.perf_counter()
        _, h_miss = post("/api/dataset", query, token)
        miss_ms = (time.perf_counter() - t_miss0) * 1000.0

        # 100 cached HTTP roundtrips over raw TCP socket (avoids urllib client overhead)
        import socket
        payload_bytes = json.dumps(query).encode()
        raw_req = (
            f"POST /api/dataset HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-Metabase-Session: {token}\r\n"
            f"Content-Length: {len(payload_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + payload_bytes
        iters = 100
        t_hit0 = time.perf_counter()
        last_resp = b""
        for _ in range(iters):
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(raw_req)
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
            s.close()
            last_resp = b"".join(chunks)
        avg_hit_ms = ((time.perf_counter() - t_hit0) * 1000.0) / iters
        assert b"X-Metabase-Cache: HIT" in last_resp, "expected cache HIT"

        # Verify XLSX export works
        xlsx_bytes, _ = post("/api/dataset/xlsx", query, token)
        assert xlsx_bytes[:4] == b"PK\x03\x04", "invalid XLSX magic"

        # Create a Saved Card + Dashboard for 1,000-concurrent-request mixed load benchmark
        card_body, _ = post("/api/card", {
            "name": "Bench Revenue KPI",
            "database_id": 1,
            "dataset_query": query,
            "display": "bar",
        }, token)
        card_id = json.loads(card_body)["id"]
        dash_body, _ = post("/api/dashboard", {"name": "Bench Exec Dashboard"}, token)
        dash_id = json.loads(dash_body)["id"]
        post(f"/api/dashboard/{dash_id}/cards", {"card_id": card_id, "row": 0, "col": 0}, token)

        from concurrent.futures import ThreadPoolExecutor
        raw_dash_req = (
            f"GET /api/dashboard/{dash_id} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-Metabase-Session: {token}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()

        def run_one(idx):
            req_bytes = raw_req if idx % 2 == 0 else raw_dash_req
            t_req0 = time.perf_counter()
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(req_bytes)
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
            s.close()
            resp = b"".join(chunks)
            assert resp.startswith(b"HTTP/1.1 200 OK"), f"req {idx} failed: {resp[:80]}"
            return (time.perf_counter() - t_req0) * 1000.0

        concurrent_total = 1000
        workers = 8
        t_conc0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            latencies = sorted(pool.map(run_one, range(concurrent_total)))
        conc_elapsed_ms = (time.perf_counter() - t_conc0) * 1000.0
        rps = concurrent_total / (conc_elapsed_ms / 1000.0)
        p50_ms = latencies[len(latencies) // 2]
        p95_ms = latencies[int(len(latencies) * 0.95)]
        p99_ms = latencies[int(len(latencies) * 0.99)]

        # Verify Prometheus /metrics endpoint after 1,000-req load
        with urllib.request.urlopen(base + "/metrics") as mresp:
            metrics_body = mresp.read().decode("utf-8")
            assert "metabase_rs_http_requests_total" in metrics_body
            assert "metabase_rs_cache_hit_ratio" in metrics_body

        rss_mb = None
        status_path = f"/proc/{proc.pid}/status"
        if os.path.exists(status_path):
            with open(status_path) as f:
                for line in f:
                    if line.startswith("VmHWM:"):
                        rss_mb = float(line.split()[1]) / 1024.0
                        break

        print(f"Live server cold init (fresh catalog + PBKDF2 admin seed): {cold_init_ms:.2f} ms")
        print(f"Live server startup latency (existing catalog): {boot_ms:.2f} ms")
        print(f"Live HTTP /api/dataset cache MISS: {miss_ms:.2f} ms ({h_miss.get('X-Metabase-Cache')})")
        print(f"Live HTTP /api/dataset cache HIT avg ({iters}x over TCP): {avg_hit_ms:.3f} ms (HIT)")
        print(
            f"Concurrent load ({concurrent_total} reqs /api/dataset + /api/dashboard/:id, {workers} workers): "
            f"total={conc_elapsed_ms:.2f} ms ({rps:.0f} req/s), p50={p50_ms:.3f} ms, p95={p95_ms:.3f} ms, p99={p99_ms:.3f} ms"
        )
        if rss_mb is not None:
            print(f"Live HTTP server Peak RSS (VmHWM): {rss_mb:.2f} MB")
            assert rss_mb < 30.0, f"Peak RSS {rss_mb:.2f} MB exceeded 30 MB budget"
    finally:
        proc.terminate()
        proc.wait(timeout=5)
PYEOF

END_NS=$(python3 -c 'import time; print(time.monotonic_ns())')
ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))
echo "Total harness bench elapsed: ${ELAPSED_MS} ms"
