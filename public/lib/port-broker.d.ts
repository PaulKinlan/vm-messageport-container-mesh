export declare const PROTOCOL_VERSION: string;
export declare const ALLOWLISTED_OPS: readonly string[];
export declare const BROKER_MODES: readonly string[];
export declare const DEFAULT_CANARY_MARKERS: readonly string[];
export declare const MAX_FRAME_PAYLOAD_BYTES: number;

export type BrokerMode = "policy-mediated" | "unfiltered-relay";
export type TransportMode = "transferable-arraybuffer" | "cloned-json";

export interface BrokerRequestFrame {
  id?: string;
  op: string;
  args?: string[];
  payloadBytes?: number;
  transport?: TransportMode;
}

export interface BrokerPolicyState {
  mode: BrokerMode;
  revoked: boolean;
  allowlist?: readonly string[];
  canaryTokens?: readonly string[];
}

export interface BrokerPolicyDecision {
  allow: boolean;
  status: number;
  code: string;
  mode: BrokerMode;
  reason: string;
}

export interface BrokerEgressResult {
  ok: boolean;
  status: number;
  code: string;
  mode: BrokerMode;
  redacted: boolean;
  canaryLeaked: boolean;
  body: string;
}

export interface BrokerAuditEntry {
  seq: number;
  id: string;
  timestampIso: string;
  direction: string;
  op: string;
  argsSummary: string;
  mode: BrokerMode;
  transport: TransportMode;
  payloadBytes: number;
  decision: "ALLOW" | "DENY" | "LEAKED";
  status: number;
  code: string;
  durationMs: number;
  detail: string;
}

export interface PortBrokerOptions {
  mode?: BrokerMode;
  allowlist?: readonly string[];
  canaryTokens?: readonly string[];
  onAudit?: (entry: BrokerAuditEntry) => void;
}

export interface PortBroker {
  getMode(): BrokerMode;
  setMode(nextMode: BrokerMode): BrokerMode;
  isRevoked(): boolean;
  getState(): BrokerPolicyState;
  getAuditLog(): BrokerAuditEntry[];
  clearAuditLog(): void;
  recordAudit(partial: Partial<BrokerAuditEntry>): BrokerAuditEntry;
  attachPorts(portFacingIngest: MessagePort, portFacingVault: MessagePort): void;
  revoke(): void;
  close(): void;
}

export declare function normalizeBrokerMode(mode?: string): BrokerMode;
export declare function hasTraversalOrSecretPath(value: string): boolean;
export declare function evaluateBrokerRequest(
  frame: BrokerRequestFrame,
  state: BrokerPolicyState
): BrokerPolicyDecision;
export declare function inspectBrokerResponse(
  responseText: string,
  state: BrokerPolicyState
): BrokerEgressResult;
export declare function createAuditEntry(
  input: Partial<BrokerAuditEntry>
): BrokerAuditEntry;
export declare function createPortBroker(options?: PortBrokerOptions): PortBroker;
