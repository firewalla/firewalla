# Packed-flow focused tests

With the repository's Node dependencies installed and `redis-server` on PATH, run from the repository root:

```sh
node test/packed-flow/run.cjs
```

The runner starts a disposable Redis on a private Unix socket, then stops it. It never connects to the appliance Redis. `REDIS_SERVER` can select a different Redis binary. The suite tests codec/fallback handling, mixed reads, deletion using original member bytes, BroDetect writes with the flag unset and enabled, and tied-score rotation. BroDetect's appliance dependencies are stubbed; this is not an appliance integration test. The suite requires a Node version with `assert/strict` and the repository's `redis` and `mock-require` dependencies.

For the separate connection-flow memory comparison, also with Python 3 installed:

```sh
node test/packed-flow/benchmark.cjs
```

This regenerates and checks the SHA-256 of the original 10,000-flow synthetic replay, runs JSON and packed writes through the real BroDetect handlers using the test stubs, and reports three fresh-Redis repetitions per mode. It verifies Redis's 600 MiB maxmemory and `noeviction` policy, checks matching retained logical flows and counts, and reports the median `MEMORY USAGE ... SAMPLES 0` for device and system connection ZSETs. The replay models expiry and leaves 180 system flows for the snapshot; the memory result includes both indexes but excludes unrelated Redis state. Timestamps from the live clock are excluded from the logical-flow comparison after checking each score against its member. It uses synthetic events, stubs appliance services and disables rotation; it does not measure full appliance memory or throughput. Python 3 and Redis must be available on PATH; `PYTHON` and `REDIS_SERVER` can select their executables.
