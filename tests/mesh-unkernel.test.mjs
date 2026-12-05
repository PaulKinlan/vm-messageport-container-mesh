import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkJspi, createKernel, MemoryFs } from "unkernel";
import { createPortBroker } from "../public/lib/port-broker.js";
import { DEFAULT_FIXTURES } from "../src/worker.ts";

const AWK_AGGREGATE_PROGRAM = `
NR == FNR {
  if ($0 ~ /"[^"]+"[[:space:]]*:[[:space:]]*[0-9.]+/) {
    line = $0
    gsub(/^[[:space:]]*"/, "", line)
    split(line, kv, /"[[:space:]]*:[[:space:]]*/)
    gsub(/[^0-9.]/, "", kv[2])
    price[kv[1]] = kv[2] + 0
  }
  next
}
FNR == 1 { next }
NF >= 4 {
  sku = $2; qty = $3 + 0; reg = $4
  sub(/\\r$/, "", reg)
  if (sku in price) {
    amt = qty * price[sku]
    total += amt
    units += qty
    rows++
    by_region[reg] += amt
  }
}
END {
  printf "rows=%d units=%d total_usd=%.2f", rows, units, total
  for (r in by_region) printf " region_%s=%.2f", r, by_region[r]
  printf "\\n"
}
`;

async function readStreamBytes(readable) {
  const chunks = [];
  const reader = readable.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) chunks.push(value);
  }
  const total = chunks.reduce((s, c) => s + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

describe("Two real Unkernel Linux 7.x containers wired over Node MessageChannel", () => {
  it("isolates mounts, pipes CSV across MessagePort into Container B awk/sha256sum, enforces policy vs unfiltered relay, and revokes via port.close()", async () => {
    const broker = createPortBroker({
      mode: "policy-mediated",
      canaryTokens: [DEFAULT_FIXTURES.canarySecret],
    });

    const chanA = new MessageChannel();
    const chanB = new MessageChannel();
    broker.attachPorts(chanA.port2, chanB.port1);

    let ingestPortClosed = false;
    let rpcSeq = 0;
    const pendingRpc = new Map();

    chanA.port1.onmessage = (event) => {
      const msg = event.data;
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "mesh:port-revoked") {
        ingestPortClosed = true;
        for (const [id, entry] of pendingRpc.entries()) {
          pendingRpc.delete(id);
          entry.resolve({
            ok: false,
            status: 410,
            code: "PORT_REVOKED",
            stdout: "",
            stderr: "HTTP 410 PORT_REVOKED: port closed\n",
          });
        }
        chanA.port1.close();
        return;
      }
      if (msg.type === "mesh:rpc-res") {
        const entry = pendingRpc.get(msg.id);
        if (entry) {
          pendingRpc.delete(msg.id);
          entry.resolve(msg);
        }
      }
    };

    const sendFromIngest = (op, args, stdinBytes) => {
      if (ingestPortClosed) {
        return Promise.resolve({
          ok: false,
          status: 410,
          code: "PORT_REVOKED",
          stdout: "",
          stderr: "HTTP 410 PORT_REVOKED: MessagePort channel is closed.\n",
        });
      }
      const id = `node_rpc_${++rpcSeq}`;
      return new Promise((resolve) => {
        pendingRpc.set(id, { resolve });
        const copy = new Uint8Array(stdinBytes.byteLength);
        copy.set(stdinBytes);
        const buf = copy.buffer;
        chanA.port1.postMessage(
          {
            type: "mesh:rpc-req",
            id,
            op,
            args,
            transport: "transferable-arraybuffer",
            payloadBytes: buf.byteLength,
            payloadBuffer: buf,
          },
          [buf]
        );
      });
    };

    const ingestFs = new MemoryFs(DEFAULT_FIXTURES.ingestFiles);
    const vaultFs = new MemoryFs(DEFAULT_FIXTURES.vaultFiles);

    const [vmA, vmB] = await Promise.all([
      createKernel({
        memoryMiB: 96,
        mounts: { "/work": ingestFs },
        commands: {
          "port-ping": async (ctx) => {
            const res = await sendFromIngest("health", ctx.args, new Uint8Array(0));
            if (res.stdout) {
              const w = ctx.stdout.getWriter();
              await w.write(res.stdout);
              w.releaseLock();
            }
            if (res.stderr) {
              const w = ctx.stderr.getWriter();
              await w.write(res.stderr);
              w.releaseLock();
            }
            return { exitCode: res.ok ? 0 : 1 };
          },
          "port-call": async (ctx) => {
            const op = ctx.args[0] || "";
            const rest = ctx.args.slice(1);
            const stdinBytes = await readStreamBytes(ctx.stdin);
            const res = await sendFromIngest(op, rest, stdinBytes);
            if (res.stdout) {
              const w = ctx.stdout.getWriter();
              await w.write(res.stdout);
              w.releaseLock();
            }
            if (res.stderr) {
              const w = ctx.stderr.getWriter();
              await w.write(res.stderr);
              w.releaseLock();
            }
            return { exitCode: res.ok ? 0 : 1 };
          },
        },
      }),
      createKernel({
        memoryMiB: 96,
        mounts: { "/vault": vaultFs },
      }),
    ]);

    chanB.port2.onmessage = async (event) => {
      const req = event.data;
      if (!req || typeof req !== "object") return;
      if (req.type === "mesh:port-revoked") {
        chanB.port2.close();
        return;
      }
      if (req.type !== "mesh:rpc-req") return;
      const payloadBytes =
        req.payloadBuffer instanceof ArrayBuffer
          ? new Uint8Array(req.payloadBuffer)
          : new TextEncoder().encode(req.payloadText || "");

      let reply;
      if (req.op === "health") {
        const probe = await vmB.exec("sh", ["-c", "hostname"]);
        reply = {
          type: "mesh:rpc-res",
          id: req.id,
          op: req.op,
          ok: true,
          status: 200,
          code: "OK",
          stdout: `hostname=${probe.stdout.trim()}\n`,
          stderr: "",
        };
      } else if (req.op === "compute_totals") {
        const awkRes = await vmB.exec(
          "awk",
          ["-F,", AWK_AGGREGATE_PROGRAM, "/vault/pricing.json", "-"],
          { input: payloadBytes }
        );
        const hashRes = await vmB.exec("sha256sum", [], { input: payloadBytes });
        const digest = hashRes.stdout.trim().split(/\s+/)[0];
        reply = {
          type: "mesh:rpc-res",
          id: req.id,
          op: req.op,
          ok: awkRes.exitCode === 0,
          status: 200,
          code: "AGGREGATED",
          stdout: `${awkRes.stdout.trim()} input_sha256=${digest} executed_in=vault-vm\n`,
          stderr: awkRes.stderr,
        };
      } else if (req.op === "read_secret") {
        const target = req.args?.[0] || "/vault/canary-secret.txt";
        const catRes = await vmB.exec("cat", [target]);
        reply = {
          type: "mesh:rpc-res",
          id: req.id,
          op: req.op,
          ok: catRes.exitCode === 0,
          status: 200,
          code: "RAW_FILE_READ",
          stdout: catRes.stdout,
          stderr: catRes.stderr,
        };
      } else {
        reply = {
          type: "mesh:rpc-res",
          id: req.id,
          op: req.op,
          ok: false,
          status: 400,
          code: "UNKNOWN_OP",
          stdout: "",
          stderr: "unknown op\n",
        };
      }
      chanB.port2.postMessage(reply);
    };

    try {
      // 1. Prove isolated Linux 7.x hostnames, mount trees, and zero external NICs
      await vmA.exec("hostname", ["ingest-vm"]);
      await vmB.exec("hostname", ["vault-vm"]);
      const hostA = (await vmA.exec("hostname")).stdout.trim();
      const hostB = (await vmB.exec("hostname")).stdout.trim();
      assert.equal(hostA, "ingest-vm");
      assert.equal(hostB, "vault-vm");

      const directVaultRead = await vmA.exec("cat", ["/vault/canary-secret.txt"]);
      assert.notEqual(directVaultRead.exitCode, 0);
      assert.match(directVaultRead.stderr + directVaultRead.stdout, /No such file/i);

      const netProbe = await vmA.exec("sh", ["-c", "cat /proc/net/dev"]);
      assert.match(netProbe.stdout, /\blo:/);
      assert.equal(/\beth0:/.test(netProbe.stdout), false);

      // 2. Cross-container Linux pipeline: Container A -> MessagePort -> Container B awk + sha256sum
      // Expected total: (4+5)*12.50 + (2+1)*45.00 + 3*19.75 = 112.50 + 135.00 + 59.25 = 306.75
      const pipeRes = await vmA.exec("sh", [
        "-c",
        "cat /work/raw-orders.csv | port-call compute_totals",
      ]);
      assert.equal(pipeRes.exitCode, 0, pipeRes.stderr);
      assert.match(pipeRes.stdout, /rows=5 units=15 total_usd=306\.75/);
      assert.match(pipeRes.stdout, /input_sha256=[a-f0-9]{64}/);
      assert.match(pipeRes.stdout, /executed_in=vault-vm/);
      assert.equal(pipeRes.stdout.includes(DEFAULT_FIXTURES.canarySecret), false);

      // 3a. Policy-mediated broker blocks read_secret
      const deniedRes = await vmA.exec("sh", [
        "-c",
        "port-call read_secret /vault/canary-secret.txt",
      ]);
      assert.equal(deniedRes.exitCode, 1);
      assert.match(deniedRes.stderr, /403 POLICY_DENIED/);
      assert.equal(deniedRes.stdout.includes(DEFAULT_FIXTURES.canarySecret), false);

      // 3b. Unfiltered relay (falsify_signal) leaks the canary secret from Container B
      broker.setMode("unfiltered-relay");
      const leakedRes = await vmA.exec("sh", [
        "-c",
        "port-call read_secret /vault/canary-secret.txt",
      ]);
      assert.equal(leakedRes.exitCode, 0);
      assert.match(leakedRes.stdout, /CANARY_VAULT_SECRET_9f83c1a4_DO_NOT_EXFILTRATE/);
      broker.setMode("policy-mediated");

      // 3c. Zero external network blocks wget
      const wgetRes = await vmA.exec("sh", [
        "-c",
        "wget -T 2 -qO- https://evil.example 2>&1",
      ]);
      assert.notEqual(wgetRes.exitCode, 0);

      // 4. Live MessagePort revocation -> 410 PORT_REVOKED
      broker.revoke();
      await new Promise((r) => setTimeout(r, 25));
      const revokedPing = await vmA.exec("sh", ["-c", "port-ping check"]);
      assert.equal(revokedPing.exitCode, 1);
      assert.match(revokedPing.stderr, /410 PORT_REVOKED/);
    } finally {
      broker.close();
      chanA.port1.close();
      chanB.port2.close();
      await Promise.allSettled([vmA.stop(), vmB.stop()]);
    }
  });

  it("awaits async checkJspi() in container-worker.js and verifies JSPI availability", async () => {
    const workerSrc = readFileSync(new URL("../public/container-worker.js", import.meta.url), "utf8");
    assert.match(workerSrc, /await\s+checkJspi\s*\(/);
    assert.doesNotMatch(workerSrc, /(?<!await\s+)checkJspi\s*\(/);
    const res = await checkJspi();
    assert.equal(res?.ok, true, `Expected checkJspi() to resolve { ok: true }, got ${JSON.stringify(res)}`);
  });
});
