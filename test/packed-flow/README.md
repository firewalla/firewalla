# Packed-flow focused tests

With the repository's Node dependencies installed and `redis-server` on PATH, run from the repository root:

```sh
node test/packed-flow/run.cjs
```

The runner starts a disposable Redis on a private Unix socket, then stops it. It never connects to the appliance Redis. `REDIS_SERVER` can select a different Redis binary. The suite tests codec/fallback handling, mixed reads, deletion using original member bytes, BroDetect writes with the flag unset and enabled, and tied-score rotation. BroDetect's appliance dependencies are stubbed; this is not an appliance integration test. The suite requires a Node version with `assert/strict` and the repository's `redis` and `mock-require` dependencies.
