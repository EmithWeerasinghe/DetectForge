# ADR-0002 — Wazuh 4.14.11 single-node via prebuilt images pinned by digest

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** DetectForge needs a real Wazuh 4.14.11 analysis engine for logtest replay (CI) and lab validation. The options were a native install in a VM, a prepackaged OVA, or `wazuh-docker`. The lab host is RAM-constrained (PLAN §2) and the whole project values exact reproducibility (PLAN §11).

## Decision

1. **Deployment is `wazuh-docker` single-node, version 4.14.11.** Docker lets us start and stop the manager, indexer and dashboard individually, which matches the lean lab profiles (P0/P1/P2, PLAN §10.1) and keeps the memory footprint controllable.

2. **Images are the official *prebuilt* images, pinned by digest — a deliberate deviation from upstream.** Upstream `wazuh-docker` ships a `single-node` compose that **builds** images locally from Dockerfiles. DetectForge instead consumes the published `wazuh/wazuh-manager`, `wazuh/wazuh-indexer` and `wazuh/wazuh-dashboard` images at `:4.14.11` and pins each by `@sha256:` digest.
   - `infra/docker/lock_images.py` resolves the tag to digests against the registry and writes `infra/docker/images.lock` (record) and `infra/docker/images.env` (the `WAZUH_*_IMAGE` values compose consumes). `--check` detects drift.
   - `compose.yml` references only the digest-pinned `${WAZUH_*_IMAGE}` variables and fails closed if they are unset.
   - **Why deviate:** a local build is neither byte-reproducible across hosts nor pinnable by digest, and it adds a build step with its own toolchain drift. A digest pin is exact, verifiable by anyone, and faster to bring up.
   - **Trade-off accepted:** we rely on the images Wazuh publishes for 4.14.11 remaining available at their digests. If a digest becomes unavailable (R11, PLAN §22), the build stops and reports rather than silently floating the tag.

3. **Exposure is explicit, not upstream defaults.** The manager publishes `1514/1515` on `${HOSTONLY_IP}` only and `55000` on loopback only; the indexer publishes no port; the dashboard is loopback-only behind a compose profile; `514/udp` is removed (PLAN §8.1, ADR-0015). The upstream `0.0.0.0` publishing is never used.

4. **Upgrades are gated.** Moving off 4.14.11 requires a new ADR plus a full CI replay against the new version. The tag is otherwise frozen.

## Consequences

- Bring-up is a pull + `up -d` (no local build), with the exact bytes recorded in `images.lock`.
- The compose file is useless without `images.env`, which is generated at HT-01; this is intentional (no accidental unpinned run).
- A guard wrapper (`df-archive-guard`) is layered on the manager entrypoint to enforce archive policy (ADR-0016 / PLAN §16.5); it execs the image's real entrypoint, confirmed against the pulled image at HT-01.
- CI uses the same digest-pinned manager image as a service, so replay runs against the exact engine the lab uses.
