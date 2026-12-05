# Phase 1 foundation verification — 5 December 2026

- Local checks: 36 tests and 4 subtests passed on Python 3.12 with a disposable PostgreSQL 18.7 cluster and mutual TLS 1.3. Independent reconciliation passed after the suite.
- New checks verify atomic journal/state/event rollback on event-write failure, contiguous event cursors, participant isolation, retry deduplication, and signed event-feed retrieval over HTTPS. Terminal settlement and its confirmation commit together.
- Development gates keep live mode disabled. The implementation accepts a private development XML profile with Ed25519 signed envelopes; it is not a claim of certified ISO 20022 processing, HSM-backed hybrid signing, dedicated bank ingress, replicated failover, or live-money readiness.
- GitHub Actions runs independently in this repo. The pipeline exercises a fresh PostgreSQL database, tests, reconciliation, and builds its own container image.
