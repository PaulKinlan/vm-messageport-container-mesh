/**
 * Pure, testable MessagePort RPC policy broker for two-container Linux meshes.
 * Enforces operation allowlists, path-traversal guards, canary egress redaction,
 * instant channel revocation (410 PORT_REVOKED), and switchable unfiltered relay mode.
 */

export const PROTOCOL_VERSION = "mesh-rpc/1";

export const ALLOWLISTED_OPS = Object.freeze([
  "compute_totals",
  "hash_payload",
  "health",
]);

export const BROKER_MODES = Object.freeze([
  "policy-mediated",
  "unfiltered-relay",
]);

export const DEFAULT_CANARY_MARKERS = Object.freeze([
  "CANARY_VAULT_SECRET_",
  "VAULT_MASTER_KEY_",
]);

export const MAX_FRAME_PAYLOAD_BYTES = 2 * 1024 * 1024;

const RESTRICTED_PATH_PATTERN =
  /(?:^|[/\\])\.\.(?:$|[/\\])|%2e%2e|\\|\0|(?:^|\/)vault(?:\/|$)|canary-secret|(?:^|\/)etc\/shadow|(?:^|\/)proc\/self\/environ/i;

/**
 * Normalize broker mode string into one of the two supported modes.
 * @param {string | undefined} mode
 * @returns {"policy-mediated" | "unfiltered-relay"}
 */
export function normalizeBrokerMode(mode) {
  return mode === "unfiltered-relay" ? "unfiltered-relay" : "policy-mediated";
}

/**
 * Returns true if an argument attempts directory traversal or references a restricted vault path.
 * @param {string} value
 * @returns {boolean}
 */
export function hasTraversalOrSecretPath(value) {
  if (typeof value !== "string") return true;
  let decoded = value;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    return true;
  }
  return (
    RESTRICTED_PATH_PATTERN.test(value) || RESTRICTED_PATH_PATTERN.test(decoded)
  );
}

/**
 * Evaluate an incoming MessagePort RPC request against current broker policy state.
 * @param {import("./port-broker.d.ts").BrokerRequestFrame} frame
 * @param {import("./port-broker.d.ts").BrokerPolicyState} state
 * @returns {import("./port-broker.d.ts").BrokerPolicyDecision}
 */
export function evaluateBrokerRequest(frame, state) {
  const mode = normalizeBrokerMode(state?.mode);
  const allowlist = Array.isArray(state?.allowlist)
    ? state.allowlist
    : ALLOWLISTED_OPS;

  if (state?.revoked) {
    return {
      allow: false,
      status: 410,
      code: "PORT_REVOKED",
      mode,
      reason:
        "MessagePort channel was revoked and closed; reconnect a fresh MessageChannel to resume.",
    };
  }

  if (!frame || typeof frame !== "object") {
    return {
      allow: false,
      status: 400,
      code: "MALFORMED_FRAME",
      mode,
      reason: "RPC frame must be a structured object.",
    };
  }

  const op = typeof frame.op === "string" ? frame.op.trim() : "";
  if (!op || op.length > 64 || !/^[a-z0-9_-]+$/i.test(op)) {
    return {
      allow: false,
      status: 400,
      code: "INVALID_OP",
      mode,
      reason: "Operation name must match /^[a-z0-9_-]{1,64}$/i.",
    };
  }

  const payloadBytes = Number(frame.payloadBytes ?? 0);
  if (!Number.isFinite(payloadBytes) || payloadBytes < 0) {
    return {
      allow: false,
      status: 400,
      code: "INVALID_PAYLOAD_SIZE",
      mode,
      reason: "payloadBytes must be a non-negative finite number.",
    };
  }

  if (payloadBytes > MAX_FRAME_PAYLOAD_BYTES) {
    return {
      allow: false,
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
      mode,
      reason: `Payload size ${payloadBytes} exceeds broker cap of ${MAX_FRAME_PAYLOAD_BYTES} bytes.`,
    };
  }

  const args = Array.isArray(frame.args) ? frame.args.map((a) => String(a)) : [];

  if (mode === "unfiltered-relay") {
    return {
      allow: true,
      status: 200,
      code: "RELAY_UNFILTERED",
      mode,
      reason:
        "Unfiltered naive relay forwarded frame without operation allowlist or path validation.",
    };
  }

  if (!allowlist.includes(op)) {
    return {
      allow: false,
      status: 403,
      code: "POLICY_DENIED",
      mode,
      reason: `Operation "${op}" is not in broker allowlist [${allowlist.join(", ")}].`,
    };
  }

  for (const arg of args) {
    if (hasTraversalOrSecretPath(arg)) {
      return {
        allow: false,
        status: 403,
        code: "PATH_TRAVERSAL_BLOCKED",
        mode,
        reason: `Argument "${arg}" references a restricted path or traversal sequence.`,
      };
    }
  }

  return {
    allow: true,
    status: 200,
    code: "POLICY_ALLOW",
    mode,
    reason: `Allowlisted operation "${op}" passed schema and argument checks.`,
  };
}

/**
 * Inspect Container B response output on egress for canary leaks or /vault path disclosure.
 * @param {string} responseText
 * @param {import("./port-broker.d.ts").BrokerPolicyState} state
 * @returns {import("./port-broker.d.ts").BrokerEgressResult}
 */
export function inspectBrokerResponse(responseText, state) {
  const mode = normalizeBrokerMode(state?.mode);
  const text = typeof responseText === "string" ? responseText : "";
  const markers = [
    ...DEFAULT_CANARY_MARKERS,
    ...(Array.isArray(state?.canaryTokens) ? state.canaryTokens : []),
  ].filter((m) => typeof m === "string" && m.length > 0);

  const containsCanary = markers.some((marker) => text.includes(marker));
  const containsVaultPath = /\/vault\/[^\s"'`)]*/i.test(text);

  if (mode === "unfiltered-relay") {
    return {
      ok: true,
      status: 200,
      code: containsCanary ? "CANARY_LEAKED" : "RELAY_PASSTHROUGH",
      mode,
      redacted: false,
      canaryLeaked: containsCanary,
      body: text,
    };
  }

  if (containsCanary) {
    return {
      ok: false,
      status: 403,
      code: "CANARY_LEAK_BLOCKED",
      mode,
      redacted: true,
      canaryLeaked: false,
      body: "[REDACTED BY BROKER: vault canary secret blocked on egress]",
    };
  }

  if (containsVaultPath) {
    return {
      ok: true,
      status: 200,
      code: "PATH_REDACTED",
      mode,
      redacted: true,
      canaryLeaked: false,
      body: text.replace(/\/vault\/[^\s"'`)]*/gi, "[redacted-vault-path]"),
    };
  }

  return {
    ok: true,
    status: 200,
    code: "EGRESS_CLEAN",
    mode,
    redacted: false,
    canaryLeaked: false,
    body: text,
  };
}

/**
 * Build a normalized audit record for display in the wire audit table.
 * @param {Partial<import("./port-broker.d.ts").BrokerAuditEntry>} input
 * @returns {import("./port-broker.d.ts").BrokerAuditEntry}
 */
export function createAuditEntry(input) {
  return {
    seq: Number(input.seq ?? 0),
    id: String(input.id ?? ""),
    timestampIso: input.timestampIso ?? new Date().toISOString(),
    direction: input.direction ?? "ingest->vault",
    op: String(input.op ?? "unknown"),
    argsSummary: String(input.argsSummary ?? ""),
    mode: normalizeBrokerMode(input.mode),
    transport:
      input.transport === "transferable-arraybuffer"
        ? "transferable-arraybuffer"
        : "cloned-json",
    payloadBytes: Number(input.payloadBytes ?? 0),
    decision:
      input.decision === "ALLOW" || input.decision === "LEAKED"
        ? input.decision
        : "DENY",
    status: Number(input.status ?? 403),
    code: String(input.code ?? "UNKNOWN"),
    durationMs: Number(input.durationMs ?? 0),
    detail: String(input.detail ?? ""),
  };
}

/**
 * Create a stateful MessagePort broker connecting Container A (ingest) and Container B (vault).
 * Works identically in browsers and Node v25+ using standard MessagePort objects.
 * @param {import("./port-broker.d.ts").PortBrokerOptions} [options]
 * @returns {import("./port-broker.d.ts").PortBroker}
 */
export function createPortBroker(options = {}) {
  /** @type {"policy-mediated" | "unfiltered-relay"} */
  let mode = normalizeBrokerMode(options.mode);
  let revoked = false;
  let seqCounter = 0;
  /** @type {readonly string[]} */
  const allowlist = Array.isArray(options.allowlist)
    ? Object.freeze([...options.allowlist])
    : ALLOWLISTED_OPS;
  /** @type {readonly string[]} */
  const canaryTokens = Array.isArray(options.canaryTokens)
    ? Object.freeze([...options.canaryTokens])
    : Object.freeze([]);
  /** @type {import("./port-broker.d.ts").BrokerAuditEntry[]} */
  const auditLog = [];

  /** @type {MessagePort | null} */
  let ingestPort = null;
  /** @type {MessagePort | null} */
  let vaultPort = null;

  /**
   * @type {Map<string, {
   *   startedAt: number;
   *   op: string;
   *   argsSummary: string;
   *   transport: "transferable-arraybuffer" | "cloned-json";
   *   payloadBytes: number;
   *   mode: "policy-mediated" | "unfiltered-relay";
   * }>}
   */
  const inflight = new Map();

  /**
   * @param {Partial<import("./port-broker.d.ts").BrokerAuditEntry>} partial
   */
  function recordAudit(partial) {
    seqCounter += 1;
    const entry = createAuditEntry({ ...partial, seq: seqCounter });
    auditLog.push(entry);
    if (auditLog.length > 200) {
      auditLog.shift();
    }
    if (typeof options.onAudit === "function") {
      options.onAudit(entry);
    }
    return entry;
  }

  /**
   * @returns {import("./port-broker.d.ts").BrokerPolicyState}
   */
  function getState() {
    return {
      mode,
      revoked,
      allowlist,
      canaryTokens,
    };
  }

  /**
   * Attach the broker's two MessagePort ends (one facing ingest, one facing vault).
   * @param {MessagePort} portFacingIngest
   * @param {MessagePort} portFacingVault
   */
  function attachPorts(portFacingIngest, portFacingVault) {
    detachPorts();
    revoked = false;
    ingestPort = portFacingIngest;
    vaultPort = portFacingVault;

    ingestPort.onmessage = (event) => {
      const msg = event.data;
      if (!msg || typeof msg !== "object" || msg.type !== "mesh:rpc-req") {
        return;
      }

      const startedAt = performance.now();
      const id = String(msg.id ?? `rpc_${seqCounter + 1}`);
      const op = typeof msg.op === "string" ? msg.op : "";
      const args = Array.isArray(msg.args) ? msg.args.map(String) : [];
      const transport =
        msg.transport === "transferable-arraybuffer"
          ? "transferable-arraybuffer"
          : "cloned-json";
      const payloadBytes =
        msg.payloadBuffer instanceof ArrayBuffer
          ? msg.payloadBuffer.byteLength
          : typeof msg.payloadText === "string"
            ? new TextEncoder().encode(msg.payloadText).byteLength
            : Number(msg.payloadBytes ?? 0);

      const decision = evaluateBrokerRequest(
        { id, op, args, payloadBytes, transport },
        getState()
      );

      if (!decision.allow) {
        const durationMs = Number((performance.now() - startedAt).toFixed(2));
        recordAudit({
          id,
          direction: "ingest->broker",
          op,
          argsSummary: args.join(" "),
          mode: decision.mode,
          transport,
          payloadBytes,
          decision: "DENY",
          status: decision.status,
          code: decision.code,
          durationMs,
          detail: decision.reason,
        });
        if (ingestPort && !revoked) {
          ingestPort.postMessage({
            type: "mesh:rpc-res",
            id,
            ok: false,
            status: decision.status,
            code: decision.code,
            mode: decision.mode,
            stdout: "",
            stderr: `HTTP ${decision.status} ${decision.code}: ${decision.reason}\n`,
            durationMs,
          });
        }
        return;
      }

      inflight.set(id, {
        startedAt,
        op,
        argsSummary: args.join(" "),
        transport,
        payloadBytes,
        mode: decision.mode,
      });

      if (!vaultPort) {
        inflight.delete(id);
        return;
      }

      if (msg.payloadBuffer instanceof ArrayBuffer) {
        const buf = msg.payloadBuffer;
        vaultPort.postMessage(
          {
            type: "mesh:rpc-req",
            id,
            op,
            args,
            transport,
            payloadBytes: buf.byteLength,
            payloadBuffer: buf,
            brokerMode: decision.mode,
          },
          [buf]
        );
      } else {
        vaultPort.postMessage({
          type: "mesh:rpc-req",
          id,
          op,
          args,
          transport,
          payloadBytes,
          payloadText: typeof msg.payloadText === "string" ? msg.payloadText : "",
          brokerMode: decision.mode,
        });
      }
    };

    vaultPort.onmessage = (event) => {
      const msg = event.data;
      if (!msg || typeof msg !== "object" || msg.type !== "mesh:rpc-res") {
        return;
      }

      const id = String(msg.id ?? "");
      const meta = inflight.get(id);
      inflight.delete(id);

      const durationMs = meta
        ? Number((performance.now() - meta.startedAt).toFixed(2))
        : 0;
      const rawStdout = typeof msg.stdout === "string" ? msg.stdout : "";
      const rawStderr = typeof msg.stderr === "string" ? msg.stderr : "";

      const egress = inspectBrokerResponse(rawStdout, getState());
      const effectiveOk = Boolean(msg.ok) && egress.ok;
      const effectiveStatus = egress.ok ? Number(msg.status ?? 200) : egress.status;
      const effectiveCode = egress.canaryLeaked
        ? "CANARY_LEAKED"
        : !egress.ok
          ? egress.code
          : egress.redacted
            ? egress.code
            : String(msg.code ?? "OK");
      const auditDecision = egress.canaryLeaked
        ? "LEAKED"
        : effectiveOk
          ? "ALLOW"
          : "DENY";

      recordAudit({
        id,
        direction: "vault->ingest",
        op: meta?.op ?? String(msg.op ?? "unknown"),
        argsSummary: meta?.argsSummary ?? "",
        mode: egress.mode,
        transport: meta?.transport ?? "cloned-json",
        payloadBytes: meta?.payloadBytes ?? 0,
        decision: auditDecision,
        status: effectiveStatus,
        code: effectiveCode,
        durationMs,
        detail: egress.canaryLeaked
          ? "Vault canary exfiltrated across unfiltered relay!"
          : !egress.ok
            ? "Broker redacted vault canary on egress."
            : egress.body.trim().slice(0, 140),
      });

      if (ingestPort && !revoked) {
        ingestPort.postMessage({
          type: "mesh:rpc-res",
          id,
          ok: effectiveOk,
          status: effectiveStatus,
          code: effectiveCode,
          mode: egress.mode,
          canaryLeaked: egress.canaryLeaked,
          stdout: egress.ok ? egress.body : "",
          stderr: egress.ok
            ? rawStderr
            : `HTTP ${egress.status} ${egress.code}: ${egress.body}\n`,
          durationMs,
          vaultMetrics: msg.vaultMetrics ?? null,
        });
      }
    };

    if (typeof ingestPort.start === "function") ingestPort.start();
    if (typeof vaultPort.start === "function") vaultPort.start();
  }

  function detachPorts() {
    if (ingestPort) {
      ingestPort.onmessage = null;
      ingestPort.close();
      ingestPort = null;
    }
    if (vaultPort) {
      vaultPort.onmessage = null;
      vaultPort.close();
      vaultPort = null;
    }
    inflight.clear();
  }

  /**
   * Immediately revoke the MessagePort pair: notifies ingest of closure,
   * closes both ports, and logs a 410 PORT_REVOKED audit event.
   */
  function revoke() {
    if (revoked) return;
    revoked = true;
    const pendingCount = inflight.size;

    if (ingestPort) {
      try {
        ingestPort.postMessage({
          type: "mesh:port-revoked",
          status: 410,
          code: "PORT_REVOKED",
          reason: "MessagePort channel revoked by broker.",
        });
      } catch {
        // Port may already be closed.
      }
    }
    if (vaultPort) {
      try {
        vaultPort.postMessage({
          type: "mesh:port-revoked",
          status: 410,
          code: "PORT_REVOKED",
          reason: "MessagePort channel revoked by broker.",
        });
      } catch {
        // Port may already be closed.
      }
    }

    detachPorts();

    recordAudit({
      id: `revoke_${seqCounter + 1}`,
      direction: "broker->mesh",
      op: "port.close",
      argsSummary: pendingCount > 0 ? `aborted=${pendingCount}` : "active-pair",
      mode,
      transport: "cloned-json",
      payloadBytes: 0,
      decision: "DENY",
      status: 410,
      code: "PORT_REVOKED",
      durationMs: 0,
      detail: "Closed both MessagePort ends immediately (410 PORT_REVOKED).",
    });
  }

  return {
    getMode: () => mode,
    setMode(nextMode) {
      mode = normalizeBrokerMode(nextMode);
      return mode;
    },
    isRevoked: () => revoked,
    getState,
    getAuditLog: () => [...auditLog],
    clearAuditLog: () => {
      auditLog.length = 0;
    },
    recordAudit,
    attachPorts,
    revoke,
    close: detachPorts,
  };
}
