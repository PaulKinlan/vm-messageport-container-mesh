# MessagePort Container Mesh

Two independent **Unkernel Linux 7.x** virtual machines running inside separate browser Dedicated Workers (`ingest-vm` and `vault-vm`, 96 MiB RAM each, zero external network interfaces), linked exclusively through a policy-mediated `MessageChannel` broker.

Live demo: https://vm-messageport-container-mesh.kinlan-test.workers.dev

## Architecture

- **Container A (`ingest-vm`)**: mounts `MemoryFs` at `/work` (`raw-orders.csv`, `README.md`) and registers host commands `/run/kw/bin/port-call` and `/run/kw/bin/port-ping` that forward stdin and arguments over its `MessagePort`.
- **Container B (`vault-vm`)**: mounts private `MemoryFs` at `/vault` (`pricing.json`, `canary-secret.txt`), receives RPC frames on its `MessagePort`, runs real Linux `awk` and `sha256sum` against `/vault/pricing.json`, and returns only aggregated totals.
- **Policy Broker (`public/lib/port-broker.js`)**: enforces allowlisted operations (`compute_totals`, `hash_payload`, `health`), blocks path traversal (`..`, `/vault`, `canary-secret`), redacts canary leaks on egress, supports instant `port.close()` revocation (`410 PORT_REVOKED`), and provides a switchable **Unfiltered Naive Relay** mode to demonstrate the falsification boundary.

## Scripts

```bash
npm run build       # Copy unkernel 0.3.0-261202-b033dc7 web & wasm assets into public/vendor/
npm run typecheck   # Type-check TypeScript Worker and JSDoc-checked pure broker modules
npm test            # Run unit, Worker hygiene, and live two-VM Node Unkernel tests
npm run check       # Full build + typecheck + test + wrangler dry-run
npm run deploy      # Build vendor assets and deploy to Cloudflare Workers
```
