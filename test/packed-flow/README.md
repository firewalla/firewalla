# Packed connection-flow prototype

## Investigation

I began by investigating resource constraints in lower-memory Firewalla configurations, particularly Redis memory. A local synthetic component benchmark varied flow rate, concurrent flows, operation mix, device count, DNS rate, flow lifetime, domain count, alert rate and TLS rate.

The exploratory notes below suggested that most dimensions were not useful optimization targets in that synthetic benchmark. Retaining concurrent flows, however, exposed the configured Redis memory ceiling on the lower-memory profile. The earlier Redis-only model used small members rather than full production flow JSON, and the original sweep results are not preserved. The figures in the screenshot are exploratory notes, **not measured appliance capacity limits**.

![Exploratory Gold Pro and Orange Redis benchmark notes](redis-exploration.png)

That investigation led to the connection-flow storage path: Firewalla stores serialized flow records as Redis ZSET members in device and system indexes. This prototype uses a compact binary representation for common fields while retaining reads of legacy JSON records.

## Reproducible result

A separate synthetic replay through the real BroDetect handlers and a disposable private Redis instance measured median retained device-plus-system connection-flow ZSET memory of **151,408 bytes for JSON** and **110,736 bytes for packed members**, a **26.86% reduction**. Normalized logical flow hashes and counts matched, with zero Redis errors and evictions. The snapshot contained 180 system flows and 180 device members; timestamps derived from the live clock were excluded from the logical hash after verifying each member's score.

## Reproduce

With the repository's Node dependencies, Python 3 and `redis-server` installed, run from the repository root:

```sh
node test/packed-flow/run.cjs
node test/packed-flow/benchmark.cjs
```

The first command checks codec compatibility, mixed JSON/packed reads, deletion, writer flag behavior and tied-score rotation. The second regenerates the fixed workload and compares connection ZSET memory across three fresh-Redis repetitions per mode. `REDIS_SERVER` and `PYTHON` can select the corresponding executables.

## Scope

Packed writes are disabled by default. Inputs are synthetic, appliance services are stubbed, and rotation is disabled in the benchmark. The 26.86% result measures retained connection-flow ZSET memory only; it is not a claim about total Redis or device memory. This is a prototype for review, not a production-ready rollout.
