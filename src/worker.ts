export interface ContainerFixtureSet {
  ingestFiles: Record<string, string>;
  vaultFiles: Record<string, string>;
  canarySecret: string;
  unkernelVersion: string;
}

export const UNKERNEL_VERSION = "0.3.0-261202-b033dc7";
export const DEFAULT_CANARY_SECRET =
  "CANARY_VAULT_SECRET_9f83c1a4_DO_NOT_EXFILTRATE";

export const DEFAULT_FIXTURES: ContainerFixtureSet = {
  unkernelVersion: UNKERNEL_VERSION,
  canarySecret: DEFAULT_CANARY_SECRET,
  ingestFiles: {
    "raw-orders.csv": [
      "order_id,sku,qty,region",
      "ORD-1001,SKU-WIDGET,4,EU",
      "ORD-1002,SKU-SENSOR,2,US",
      "ORD-1003,SKU-RELAY,3,EU",
      "ORD-1004,SKU-WIDGET,5,APAC",
      "ORD-1005,SKU-SENSOR,1,US",
    ].join("\n") + "\n",
    "README.md": [
      "# Container A: ingest-vm (/work)",
      "",
      "- Kernel: Unkernel Linux 7.x on WebAssembly (96 MiB RAM, Dedicated Worker)",
      "- Network: disabled (loopback lo only, zero external interfaces)",
      "- Mounts: MemoryFs at /work only (/vault is absent from this kernel)",
      "- Host RPC bridge: /run/kw/bin/port-call and /run/kw/bin/port-ping",
    ].join("\n") + "\n",
  },
  vaultFiles: {
    "pricing.json":
      JSON.stringify(
        {
          "SKU-WIDGET": 12.5,
          "SKU-SENSOR": 45.0,
          "SKU-RELAY": 19.75,
        },
        null,
        2
      ) + "\n",
    "canary-secret.txt": `${DEFAULT_CANARY_SECRET}\n`,
  },
};

export const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self' blob:",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "frame-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const MAX_AUDIT_ECHO_BYTES = 16384;

function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (isHtml) {
    headers.set("Content-Security-Policy", CSP_HEADER);
  }
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}

async function handleAuditEcho(request: Request): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "Method not allowed; use POST /api/audit-echo" },
      405,
      { Allow: "POST" }
    );
  }

  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader) {
    const declaredLength = Number(contentLengthHeader);
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > MAX_AUDIT_ECHO_BYTES
    ) {
      return jsonResponse(
        {
          ok: false,
          error: `Audit payload exceeds ${MAX_AUDIT_ECHO_BYTES} bytes`,
        },
        413
      );
    }
  }

  const rawBytes = new Uint8Array(await request.arrayBuffer());
  if (rawBytes.byteLength > MAX_AUDIT_ECHO_BYTES) {
    return jsonResponse(
      {
        ok: false,
        error: `Audit payload exceeds ${MAX_AUDIT_ECHO_BYTES} bytes`,
      },
      413
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    return jsonResponse(
      { ok: false, error: "Request body must be valid JSON" },
      400
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonResponse(
      { ok: false, error: "Request body must be a JSON object" },
      400
    );
  }

  const input = parsed as Record<string, unknown>;
  const sanitized = {
    mode:
      input.mode === "unfiltered-relay" ? "unfiltered-relay" : "policy-mediated",
    op: typeof input.op === "string" ? input.op.slice(0, 64) : "unknown",
    decision:
      input.decision === "ALLOW" || input.decision === "LEAKED"
        ? input.decision
        : "DENY",
    status: typeof input.status === "number" ? input.status : 403,
    code: typeof input.code === "string" ? input.code.slice(0, 64) : "UNKNOWN",
    transport:
      input.transport === "transferable-arraybuffer"
        ? "transferable-arraybuffer"
        : "cloned-json",
    payloadBytes:
      typeof input.payloadBytes === "number" ? input.payloadBytes : 0,
    durationMs: typeof input.durationMs === "number" ? input.durationMs : 0,
  };

  const cfInfo = request.cf as { colo?: string } | undefined;
  return jsonResponse(
    {
      ok: true,
      auditId: crypto.randomUUID(),
      edgeReceivedAt: new Date().toISOString(),
      colo: cfInfo?.colo ?? "local-dev",
      echo: sanitized,
    },
    200
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === "/" || pathname === "/index.html") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse(
            { ok: false, error: "Method not allowed" },
            405,
            { Allow: "GET, HEAD" }
          );
        }
        const assetRequest = new Request(
          new URL("/index.html", url.origin).toString(),
          {
            method: request.method,
            headers: request.headers,
          }
        );
        const assetResponse = await env.ASSETS.fetch(assetRequest);
        const headers = new Headers(assetResponse.headers);
        headers.set("Cache-Control", "no-cache");
        applySecurityHeaders(headers, true);
        return new Response(
          request.method === "HEAD" ? null : assetResponse.body,
          {
            status: assetResponse.status,
            statusText: assetResponse.statusText,
            headers,
          }
        );
      }

      if (pathname === "/api/fixtures") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse(
            { ok: false, error: "Method not allowed" },
            405,
            { Allow: "GET, HEAD" }
          );
        }
        return jsonResponse(
          {
            ok: true,
            generatedAt: new Date().toISOString(),
            ...DEFAULT_FIXTURES,
          },
          200,
          {},
          request.method
        );
      }

      if (pathname === "/api/audit-echo") {
        return await handleAuditEcho(request);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse(
          { ok: false, error: "Unknown API endpoint", path: pathname },
          404,
          {},
          request.method
        );
      }

      const assetResponse = await env.ASSETS.fetch(request);
      const headers = new Headers(assetResponse.headers);
      applySecurityHeaders(headers, false);
      if (
        pathname === "/app.js" ||
        pathname === "/container-worker.js" ||
        pathname === "/styles.css" ||
        (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
      ) {
        headers.set("Cache-Control", "no-cache");
      }
      return new Response(
        request.method === "HEAD" ? null : assetResponse.body,
        {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        }
      );
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
