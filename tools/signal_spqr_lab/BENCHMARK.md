# QORVEX SPQR performance benchmark

Run the repeatable benchmark from the project root:

    .\.venv\Scripts\python.exe tools\signal_spqr_lab\benchmark.py

Options:
    --count 12
    --warmup 2
    --sizes 64,1024,16384,65536
    --workers 4
    --output benchmarks\results\spqr-performance.json

The report captures send/persist, receive/persist, acknowledgement/persist and
round-trip latency distributions (min/mean/p50/p95/p99/max), message and payload
throughput, sampled endpoint working set, a concurrent send burst, and recovery
time after killing and restarting a sender with a pending durable outbox item.

Each endpoint is an independent Python process with its own encrypted SQLite
database. Latency includes the JSON-lines test harness, Python session wrapper,
native SPQR subprocess and SQLite encrypted-state transaction. The concurrent
operation launches multiple caller threads; the store write transaction
serializes ratchet state updates. It is not a parallel cryptographic ratchet
update benchmark.

The working-set value is sampled at each completed message round trip, not by a
continuous profiler. This is a local diagnostic; no public performance claim
should be made from one machine or one run. For comparisons, keep the machine,
power plan, binary, Python version and benchmark arguments unchanged. The fixture
database password is test-only and must never be reused for real data.

To include the maximum 1 MiB application payload, pass --sizes 1048576.
Expect higher transient memory use because test JSON framing materializes
base64 representations in memory.
