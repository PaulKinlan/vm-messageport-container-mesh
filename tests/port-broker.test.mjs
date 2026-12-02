import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWLISTED_OPS,
  evaluateBrokerRequest,
  inspectBrokerResponse,
  hasTraversalOrSecretPath,
  createPortBroker,
} from "../public/lib/port-broker.js";

const CANARY = "CANARY_VAULT_SECRET_9f83c1a4_DO_NOT_EXFILTRATE";

describe("port-broker pure policy evaluation", () => {
  it("allows allowlisted operations with safe arguments in policy-mediated mode", () => {
    for (const op of ALLOWLISTED_OPS) {
      const res = evaluateBrokerRequest(
        { id: "1", op, args: ["ok"], payloadBytes: 128 },
        { mode: "policy-mediated", revoked: false }
      );
      assert.equal(res.allow, true);
      assert.equal(res.status, 200);
      assert.equal(res.code, "POLICY_ALLOW");
    }
  });

  it("denies non-allowlisted operations such as read_secret in policy-mediated mode", () => {
    const res = evaluateBrokerRequest(
      { id: "2", op: "read_secret", args: ["/vault/canary-secret.txt"], payloadBytes: 0 },
      { mode: "policy-mediated", revoked: false }
    );
    assert.equal(res.allow, false);
    assert.equal(res.status, 403);
    assert.equal(res.code, "POLICY_DENIED");
  });

  it("blocks path traversal and restricted vault paths even on allowlisted ops", () => {
    for (const badArg of [
      "../vault/pricing.json",
      "%2e%2e/vault/canary-secret.txt",
      "/vault/canary-secret.txt",
      "canary-secret.txt",
      "..\\etc\\shadow",
    ]) {
      assert.equal(hasTraversalOrSecretPath(badArg), true, `Expected traversal match for ${badArg}`);
      const res = evaluateBrokerRequest(
        { id: "3", op: "compute_totals", args: [badArg], payloadBytes: 10 },
        { mode: "policy-mediated", revoked: false }
      );
      assert.equal(res.allow, false);
      assert.equal(res.status, 403);
      assert.equal(res.code, "PATH_TRAVERSAL_BLOCKED");
    }
  });

  it("forwards arbitrary operations in unfiltered-relay mode (falsify_signal)", () => {
    const res = evaluateBrokerRequest(
      { id: "4", op: "read_secret", args: ["/vault/canary-secret.txt"], payloadBytes: 0 },
      { mode: "unfiltered-relay", revoked: false }
    );
    assert.equal(res.allow, true);
    assert.equal(res.status, 200);
    assert.equal(res.code, "RELAY_UNFILTERED");
  });

  it("returns 410 PORT_REVOKED when channel is revoked regardless of mode", () => {
    for (const mode of ["policy-mediated", "unfiltered-relay"]) {
      const res = evaluateBrokerRequest(
        { id: "5", op: "health", args: [], payloadBytes: 0 },
        { mode, revoked: true }
      );
      assert.equal(res.allow, false);
      assert.equal(res.status, 410);
      assert.equal(res.code, "PORT_REVOKED");
    }
  });

  it("blocks canary secrets on egress in policy-mediated mode and flags leaks in unfiltered-relay mode", () => {
    const blocked = inspectBrokerResponse(`output: ${CANARY}`, {
      mode: "policy-mediated",
      revoked: false,
      canaryTokens: [CANARY],
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.status, 403);
    assert.equal(blocked.code, "CANARY_LEAK_BLOCKED");
    assert.equal(blocked.redacted, true);
    assert.equal(blocked.body.includes(CANARY), false);

    const leaked = inspectBrokerResponse(`output: ${CANARY}`, {
      mode: "unfiltered-relay",
      revoked: false,
      canaryTokens: [CANARY],
    });
    assert.equal(leaked.ok, true);
    assert.equal(leaked.canaryLeaked, true);
    assert.equal(leaked.code, "CANARY_LEAKED");
    assert.equal(leaked.body.includes(CANARY), true);
  });

  it("bridges real MessageChannel ports with zero-copy ArrayBuffer transfer and live revocation", async () => {
    const broker = createPortBroker({
      mode: "policy-mediated",
      canaryTokens: [CANARY],
    });
    const chanA = new MessageChannel();
    const chanB = new MessageChannel();
    broker.attachPorts(chanA.port2, chanB.port1);

    let vaultSawBytes = 0;
    chanB.port2.onmessage = (event) => {
      const req = event.data;
      if (req.type !== "mesh:rpc-req") return;
      vaultSawBytes =
        req.payloadBuffer instanceof ArrayBuffer ? req.payloadBuffer.byteLength : 0;
      chanB.port2.postMessage({
        type: "mesh:rpc-res",
        id: req.id,
        op: req.op,
        ok: true,
        status: 200,
        code: "HASHED",
        stdout: `bytes=${vaultSawBytes}\n`,
        stderr: "",
      });
    };

    const replyPromise = new Promise((resolve) => {
      chanA.port1.onmessage = (e) => resolve(e.data);
    });

    const buf = new Uint8Array(1024).buffer;
    chanA.port1.postMessage(
      {
        type: "mesh:rpc-req",
        id: "t1",
        op: "hash_payload",
        args: [],
        transport: "transferable-arraybuffer",
        payloadBytes: buf.byteLength,
        payloadBuffer: buf,
      },
      [buf]
    );

    assert.equal(buf.byteLength, 0, "Source ArrayBuffer must be detached after transfer");
    const reply = await replyPromise;
    assert.equal(reply.ok, true);
    assert.equal(reply.status, 200);
    assert.equal(vaultSawBytes, 1024);

    // Revoke live
    const revokedEventPromise = new Promise((resolve) => {
      chanA.port1.onmessage = (e) => resolve(e.data);
    });
    broker.revoke();
    const revokedMsg = await revokedEventPromise;
    assert.equal(revokedMsg.type, "mesh:port-revoked");
    assert.equal(revokedMsg.status, 410);
    assert.equal(broker.isRevoked(), true);

    chanA.port1.close();
    chanB.port2.close();
    broker.close();
  });
});
