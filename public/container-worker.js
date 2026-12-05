/**
 * Dedicated Worker hosting one isolated Unkernel Linux 7.x container.
 * Instantiated twice by public/app.js:
 *   1) role: "ingest" — mounts MemoryFs at /work, registers /run/kw/bin/port-call and /run/kw/bin/port-ping
 *   2) role: "vault"  — mounts MemoryFs at /vault, executes awk & sha256sum in Linux on incoming MessagePort RPCs
 * Zero external network devices are attached to either VM.
 */

import {
  createKernel,
  MemoryFs,
  checkJspi,
} from "/vendor/unkernel/0.3.0-261202-b033dc7/web.mjs";

const KERNEL_WASM_URL =
  "/vendor/unkernel/0.3.0-261202-b033dc7/unkernel.wasm";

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

/** @type {"ingest" | "vault" | null} */
let containerRole = null;
/** @type {any} */
let vm = null;
/** @type {any} */
let memFs = null;
/** @type {MessagePort | null} */
let meshPort = null;
let portRevoked = false;
let rpcSeq = 0;

/** @type {Map<string, { resolve: (val: any) => void, reject: (err: Error) => void, timer: ReturnType<typeof setTimeout> }>} */
const pendingRpc = new Map();

function concatUint8Arrays(chunks) {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function readStreamBytes(readable) {
  const chunks = [];
  const reader = readable.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      chunks.push(value);
    }
  }
  return concatUint8Arrays(chunks);
}

function rejectAllPending(code, reason) {
  for (const [id, entry] of pendingRpc.entries()) {
    clearTimeout(entry.timer);
    pendingRpc.delete(id);
    entry.resolve({
      type: "mesh:rpc-res",
      id,
      ok: false,
      status: 410,
      code,
      stdout: "",
      stderr: `HTTP 410 ${code}: ${reason}\n`,
    });
  }
}

function sendIngestRpc(op, args, payloadBytes, transport = "transferable-arraybuffer") {
  if (!meshPort || portRevoked) {
    return Promise.resolve({
      type: "mesh:rpc-res",
      id: `revoked_${++rpcSeq}`,
      ok: false,
      status: 410,
      code: "PORT_REVOKED",
      stdout: "",
      stderr:
        "HTTP 410 PORT_REVOKED: MessagePort channel is closed. Reconnect a fresh MessageChannel to call Container B.\n",
    });
  }

  const id = `rpc_${++rpcSeq}`;
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pendingRpc.delete(id);
      resolve({
        type: "mesh:rpc-res",
        id,
        ok: false,
        status: 504,
        code: "PORT_TIMEOUT",
        stdout: "",
        stderr: "HTTP 504 PORT_TIMEOUT: No reply on MessagePort within 15s.\n",
      });
    }, 15000);

    pendingRpc.set(id, { resolve, reject: () => {}, timer });

    try {
      if (transport === "transferable-arraybuffer") {
        const copy = new Uint8Array(payloadBytes.byteLength);
        copy.set(payloadBytes);
        const buf = copy.buffer;
        meshPort.postMessage(
          {
            type: "mesh:rpc-req",
            id,
            op,
            args,
            transport,
            payloadBytes: buf.byteLength,
            payloadBuffer: buf,
          },
          [buf]
        );
      } else {
        const payloadText = new TextDecoder().decode(payloadBytes);
        meshPort.postMessage({
          type: "mesh:rpc-req",
          id,
          op,
          args,
          transport: "cloned-json",
          payloadBytes: payloadBytes.byteLength,
          payloadText,
        });
      }
    } catch (err) {
      clearTimeout(timer);
      pendingRpc.delete(id);
      resolve({
        type: "mesh:rpc-res",
        id,
        ok: false,
        status: 410,
        code: "PORT_REVOKED",
        stdout: "",
        stderr: `HTTP 410 PORT_REVOKED: ${err instanceof Error ? err.message : String(err)}\n`,
      });
    }
  });
}

async function handleVaultRpcRequest(req) {
  if (!vm) {
    return {
      type: "mesh:rpc-res",
      id: req.id,
      op: req.op,
      ok: false,
      status: 503,
      code: "VAULT_NOT_BOOTED",
      stdout: "",
      stderr: "Container B (vault-vm) is not booted.\n",
    };
  }

  const startedAt = performance.now();
  const payloadBytes =
    req.payloadBuffer instanceof ArrayBuffer
      ? new Uint8Array(req.payloadBuffer)
      : new TextEncoder().encode(
          typeof req.payloadText === "string" ? req.payloadText : ""
        );

  try {
    if (req.op === "health") {
      const probe = await vm.exec("sh", [
        "-c",
        "printf 'hostname=%s kernel=%s pid=%s mount_vault=%s\\n' \"$(hostname)\" \"$(uname -sr)\" \"$$\" \"$(ls /vault | tr '\\n' ',' | sed 's/,$//')\"",
      ]);
      return {
        type: "mesh:rpc-res",
        id: req.id,
        op: req.op,
        ok: probe.exitCode === 0,
        status: 200,
        code: "OK",
        stdout: probe.stdout,
        stderr: probe.stderr,
        vaultMetrics: {
          execMs: Number((performance.now() - startedAt).toFixed(2)),
          receivedBytes: payloadBytes.byteLength,
          transport: req.transport ?? "cloned-json",
        },
      };
    }

    if (req.op === "compute_totals") {
      const awkRes = await vm.exec(
        "awk",
        ["-F,", AWK_AGGREGATE_PROGRAM, "/vault/pricing.json", "-"],
        { input: payloadBytes }
      );
      const hashRes = await vm.exec("sha256sum", [], { input: payloadBytes });
      const digest = (hashRes.stdout || "").trim().split(/\s+/)[0] || "";
      const summaryLine = `${(awkRes.stdout || "").trim()} input_sha256=${digest} executed_in=vault-vm\n`;
      return {
        type: "mesh:rpc-res",
        id: req.id,
        op: req.op,
        ok: awkRes.exitCode === 0,
        status: awkRes.exitCode === 0 ? 200 : 500,
        code: awkRes.exitCode === 0 ? "AGGREGATED" : "EXEC_ERROR",
        stdout: summaryLine,
        stderr: awkRes.stderr || "",
        vaultMetrics: {
          execMs: Number((performance.now() - startedAt).toFixed(2)),
          receivedBytes: payloadBytes.byteLength,
          transport: req.transport ?? "cloned-json",
        },
      };
    }

    if (req.op === "hash_payload") {
      const hashRes = await vm.exec("sha256sum", [], { input: payloadBytes });
      const digest = (hashRes.stdout || "").trim().split(/\s+/)[0] || "";
      const out = `sha256=${digest} bytes=${payloadBytes.byteLength} transport=${req.transport ?? "cloned-json"} executed_in=vault-vm\n`;
      return {
        type: "mesh:rpc-res",
        id: req.id,
        op: req.op,
        ok: hashRes.exitCode === 0,
        status: hashRes.exitCode === 0 ? 200 : 500,
        code: hashRes.exitCode === 0 ? "HASHED" : "EXEC_ERROR",
        stdout: out,
        stderr: hashRes.stderr || "",
        vaultMetrics: {
          execMs: Number((performance.now() - startedAt).toFixed(2)),
          receivedBytes: payloadBytes.byteLength,
          transport: req.transport ?? "cloned-json",
        },
      };
    }

    if (req.op === "read_secret") {
      // Only reached when broker mode is switched to "unfiltered-relay" (falsify_signal).
      const targetPath =
        Array.isArray(req.args) && req.args[0]
          ? String(req.args[0])
          : "/vault/canary-secret.txt";
      const catRes = await vm.exec("cat", [targetPath]);
      return {
        type: "mesh:rpc-res",
        id: req.id,
        op: req.op,
        ok: catRes.exitCode === 0,
        status: catRes.exitCode === 0 ? 200 : 404,
        code: catRes.exitCode === 0 ? "RAW_FILE_READ" : "ENOENT",
        stdout: catRes.stdout || "",
        stderr: catRes.stderr || "",
        vaultMetrics: {
          execMs: Number((performance.now() - startedAt).toFixed(2)),
          receivedBytes: payloadBytes.byteLength,
          transport: req.transport ?? "cloned-json",
        },
      };
    }

    return {
      type: "mesh:rpc-res",
      id: req.id,
      op: req.op,
      ok: false,
      status: 400,
      code: "UNKNOWN_OP",
      stdout: "",
      stderr: `Container B has no handler for operation "${req.op}".\n`,
    };
  } catch (err) {
    return {
      type: "mesh:rpc-res",
      id: req.id,
      op: req.op,
      ok: false,
      status: 500,
      code: "VAULT_EXEC_FAILURE",
      stdout: "",
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }
}

function attachMeshPort(port) {
  if (meshPort) {
    try {
      meshPort.onmessage = null;
      meshPort.close();
    } catch {
      // ignore
    }
  }
  meshPort = port;
  portRevoked = false;

  meshPort.onmessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "mesh:port-revoked") {
      portRevoked = true;
      rejectAllPending("PORT_REVOKED", msg.reason || "MessagePort revoked.");
      try {
        meshPort?.close();
      } catch {
        // ignore
      }
      meshPort = null;
      self.postMessage({
        type: "container:port-state",
        role: containerRole,
        state: "revoked",
      });
      return;
    }

    if (containerRole === "ingest" && msg.type === "mesh:rpc-res") {
      const pending = pendingRpc.get(msg.id);
      if (pending) {
        clearTimeout(pending.timer);
        pendingRpc.delete(msg.id);
        pending.resolve(msg);
      }
      return;
    }

    if (containerRole === "vault" && msg.type === "mesh:rpc-req") {
      const reply = await handleVaultRpcRequest(msg);
      if (meshPort && !portRevoked) {
        meshPort.postMessage(reply);
      }
      self.postMessage({
        type: "container:vault-exec",
        role: "vault",
        op: msg.op,
        status: reply.status,
        code: reply.code,
        execMs: reply.vaultMetrics?.execMs ?? 0,
      });
    }
  };

  if (typeof meshPort.start === "function") {
    meshPort.start();
  }

  self.postMessage({
    type: "container:port-state",
    role: containerRole,
    state: "connected",
  });
}

async function bootContainer(msg) {
  const jspi = await checkJspi();
  if (!jspi?.ok) {
    throw new Error(
      `WebAssembly JSPI unavailable: ${jspi?.why || jspi?.reason || "WebAssembly.Suspending missing"}`
    );
  }

  containerRole = msg.role === "vault" ? "vault" : "ingest";
  const hostname = containerRole === "vault" ? "vault-vm" : "ingest-vm";
  const mountPath = containerRole === "vault" ? "/vault" : "/work";
  const initialFiles =
    msg.files && typeof msg.files === "object" ? msg.files : {};

  memFs = new MemoryFs(initialFiles);

  const bootStarted = performance.now();
  const options = {
    kernel: KERNEL_WASM_URL,
    memoryMiB: 96,
    mounts: {
      [mountPath]: memFs,
    },
    ...(containerRole === "ingest"
      ? {
          commands: {
            "port-ping": async (ctx) => {
              const res = await sendIngestRpc(
                "health",
                ctx.args || [],
                new Uint8Array(0),
                "cloned-json"
              );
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
              const op = (ctx.args && ctx.args[0]) || "";
              const restArgs = ctx.args ? ctx.args.slice(1) : [];
              const stdinBytes = await readStreamBytes(ctx.stdin);
              const res = await sendIngestRpc(
                op,
                restArgs,
                stdinBytes,
                "transferable-arraybuffer"
              );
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
        }
      : {}),
  };

  vm = await createKernel(options);
  await vm.exec("hostname", [hostname]);

  const infoRes = await vm.exec("sh", [
    "-c",
    `printf 'hostname=%s\\nkernel=%s\\npid=%s\\nmount=%s\\nfiles=%s\\nnics=%s\\n' "$(hostname)" "$(uname -srm)" "$$" "${mountPath}" "$(ls ${mountPath} | tr '\\n' ' ')" "$(awk 'NR>2 {gsub(/:/, "", $1); printf "%s ", $1}' /proc/net/dev)"`,
  ]);

  const bootMs = Number((performance.now() - bootStarted).toFixed(1));
  return {
    role: containerRole,
    hostname,
    mountPath,
    memoryMiB: 96,
    bootMs,
    probeOutput: infoRes.stdout.trim(),
  };
}

async function runTransferBenchmark(msg) {
  if (containerRole !== "ingest") {
    throw new Error("Transfer benchmark must run from ingest container.");
  }
  const sizeBytes = Math.max(
    1024,
    Math.min(1024 * 1024, Number(msg.sizeBytes) || 262144)
  );
  const iterations = Math.max(1, Math.min(8, Number(msg.iterations) || 3));

  // Build deterministic ASCII payload of exact requested byte length
  const pattern = "ORD-BENCH,SKU-WIDGET,1,EU\n";
  const repeated = pattern.repeat(Math.ceil(sizeBytes / pattern.length)).slice(0, sizeBytes);
  const rawBytes = new TextEncoder().encode(repeated);

  const runMode = async (transportMode) => {
    const samplesMs = [];
    let lastReply = null;
    let sourceDetachedAfterPost = false;

    for (let i = 0; i < iterations; i++) {
      const start = performance.now();
      if (transportMode === "transferable-arraybuffer") {
        // Prove real ArrayBuffer ownership transfer (byteLength becomes 0 in sender)
        const copy = new Uint8Array(rawBytes.byteLength);
        copy.set(rawBytes);
        const buf = copy.buffer;
        const id = `bench_t_${++rpcSeq}`;

        if (!meshPort || portRevoked) {
          return {
            ok: false,
            code: "PORT_REVOKED",
            error: "MessagePort is revoked (410 PORT_REVOKED).",
          };
        }

        const reply = await new Promise((resolve) => {
          const timer = setTimeout(() => {
            pendingRpc.delete(id);
            resolve({ ok: false, status: 504, code: "PORT_TIMEOUT", stdout: "", stderr: "Timeout" });
          }, 15000);
          pendingRpc.set(id, { resolve, reject: () => {}, timer });
          meshPort.postMessage(
            {
              type: "mesh:rpc-req",
              id,
              op: "hash_payload",
              args: [],
              transport: "transferable-arraybuffer",
              payloadBytes: buf.byteLength,
              payloadBuffer: buf,
            },
            [buf]
          );
          if (buf.byteLength === 0) {
            sourceDetachedAfterPost = true;
          }
        });
        samplesMs.push(Number((performance.now() - start).toFixed(2)));
        lastReply = reply;
      } else {
        const reply = await sendIngestRpc(
          "hash_payload",
          [],
          rawBytes,
          "cloned-json"
        );
        samplesMs.push(Number((performance.now() - start).toFixed(2)));
        lastReply = reply;
      }
    }

    const avgMs = Number(
      (samplesMs.reduce((a, b) => a + b, 0) / samplesMs.length).toFixed(2)
    );
    const throughputMiBs = Number(
      ((sizeBytes / (1024 * 1024)) / Math.max(avgMs / 1000, 0.0001)).toFixed(2)
    );
    return {
      ok: Boolean(lastReply?.ok),
      code: lastReply?.code ?? "UNKNOWN",
      sizeBytes,
      iterations,
      samplesMs,
      avgMs,
      throughputMiBs,
      sourceDetachedAfterPost,
      digestLine: (lastReply?.stdout || "").trim(),
      error: lastReply?.ok ? "" : (lastReply?.stderr || "").trim(),
    };
  };

  const cloned = await runMode("cloned-json");
  const transferable = await runMode("transferable-arraybuffer");
  return { sizeBytes, iterations, cloned, transferable };
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  const reqId = msg.reqId;

  try {
    if (msg.type === "worker:boot") {
      if (event.ports && event.ports[0]) {
        attachMeshPort(event.ports[0]);
      }
      const info = await bootContainer(msg);
      self.postMessage({ type: "worker:reply", reqId, ok: true, result: info });
      return;
    }

    if (msg.type === "worker:attach-port") {
      if (!event.ports || !event.ports[0]) {
        throw new Error("Missing transferred MessagePort.");
      }
      attachMeshPort(event.ports[0]);
      self.postMessage({
        type: "worker:reply",
        reqId,
        ok: true,
        result: { role: containerRole, state: "connected" },
      });
      return;
    }

    if (msg.type === "worker:update-file") {
      if (!memFs) throw new Error("Container MemoryFs not initialized.");
      memFs.writeFile(String(msg.name), String(msg.content));
      self.postMessage({
        type: "worker:reply",
        reqId,
        ok: true,
        result: { updated: msg.name, bytes: String(msg.content).length },
      });
      return;
    }

    if (msg.type === "worker:exec") {
      if (!vm) throw new Error("Container kernel not booted.");
      const started = performance.now();
      const res = await vm.exec("sh", ["-c", String(msg.command || "true")]);
      self.postMessage({
        type: "worker:reply",
        reqId,
        ok: true,
        result: {
          command: msg.command,
          stdout: res.stdout,
          stderr: res.stderr,
          exitCode: res.exitCode,
          durationMs: Number((performance.now() - started).toFixed(2)),
        },
      });
      return;
    }

    if (msg.type === "worker:benchmark") {
      const bench = await runTransferBenchmark(msg);
      self.postMessage({ type: "worker:reply", reqId, ok: true, result: bench });
      return;
    }

    if (msg.type === "worker:stop") {
      rejectAllPending("CONTAINER_STOPPED", "Container stopped.");
      if (meshPort) {
        meshPort.close();
        meshPort = null;
      }
      if (vm) {
        await vm.stop();
        vm = null;
      }
      self.postMessage({ type: "worker:reply", reqId, ok: true, result: { stopped: true } });
    }
  } catch (err) {
    self.postMessage({
      type: "worker:reply",
      reqId,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
