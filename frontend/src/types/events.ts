/** Generated-by-hand mirror of backend/src/pqsatsec/events/models.py.
 *  Regenerate via `npm run gen:types` after `python -m pqsatsec schema`.
 *  Import event types ONLY from here (Req 12.5). */

export type Source =
  | "sim" | "detector" | "recovery" | "director" | "attacker"
  | "sat_agent" | "hil" | "ground" | "cli" | "conformance" | "bench";

export type FsmState = "NORMAL" | "SUSPECT" | "COMPROMISED" | "SAFE_MODE" | "REKEY";
export type FrameType = "TM" | "TC" | "HS" | "SOS" | "HEARTBEAT";
export type RejectReason =
  | "replay_reject" | "aead_fail" | "sig_verify_fail" | "unexpected_handshake"
  | "rate_limited" | "downgrade" | "suite_mismatch";

export interface FrameFields {
  frame_id: number;
  frame_type: FrameType;
  dir: "up" | "down";
  size_b: number;
  channel: "primary" | "backup";
  origin: "legit" | "attacker";
  session_id: string;
  counter: number;
  suite: string;
  preview_hex: string;
  truncated: boolean;
}

export interface EnvelopeBase {
  v: number;
  seq: number;
  run_id: string;
  t_wall: number;
  t_sim: number;
  source: Source;
}

export interface RecoverySummary {
  attack_kind: string;
  suite_before: string;
  suite_after: string;
  t: Partial<Record<"attack_start" | "suspect" | "compromised" | "zeroized" | "sos_first" | "sos_ack" | "rekey_start" | "normal", number | null>>;
  durations_s: { detect: number; zeroize: number; sos: number; rekey: number; total: number };
  sos_attempts: number;
  bytes: { sos_up: number; sos_down: number; rekey_up: number; rekey_down: number };
  frames_rejected_during: number;
  energy_mj_est: number | null;
  provenance: Record<string, string>;
}

export type EventData =
  | { type: "run_started"; suite: string; profile: string; link: string; seed: number; speed: number; scenario: string | null; hil: boolean }
  | { type: "run_stopped"; reason: string }
  | { type: "status_snapshot"; state: string; fsm_state: FsmState; suite: string; profile: string; link: string; seed: number; speed: number; session_id: string; keys: string; channel: "primary" | "backup"; counters: Record<string, number>; detector: Record<string, number>; attacks: string[]; rekey_margin_pct: number; run_id: string }
  | ({ type: "frame_tx" } & FrameFields)
  | ({ type: "frame_rx"; latency_ms: number; verified: true } & FrameFields)
  | ({ type: "frame_rejected"; reason: RejectReason; weight: number } & FrameFields)
  | ({ type: "frame_dropped"; reason: "loss" | "congestion" | "rate_limit" } & FrameFields)
  | { type: "frame_batch"; count: number; frames: Array<Record<string, unknown>> }
  | { type: "telemetry_received"; altitude_km: number | null; velocity_kms: number | null; lat_deg: number | null; lon_deg: number | null; temperature_c: number | null; battery_pct: number | null; cpu_pct: number | null; mem_kib: number | null; source_label: string; provenance: "simulated" | "measured" }
  | { type: "fsm_transition"; from_state: FsmState; to_state: FsmState; reason: string; score: number }
  | { type: "detector_signal"; score: number; threshold_suspect: number; threshold_compromised: number; window_s: number; signals: Array<{ signal: string; count: number; weight: number; contrib: number }>; offending: Array<{ frame_id: number; reason: string; size_b: number }> }
  | { type: "attack_started"; kind: "passive" | "replay" | "tamper" | "inject" | "dos"; params: Record<string, unknown>; by: string }
  | { type: "attack_stopped"; kind: "passive" | "replay" | "tamper" | "inject" | "dos"; by: string }
  | { type: "keys_zeroized"; reason: "suite_switch" | "compromise" | "operator" | "rekey"; session_id: string; items: string[]; verified_zero: boolean; best_effort: boolean }
  | { type: "suite_switch_requested"; from_suite: string; to_suite: string; by: string }
  | { type: "suite_switch_completed"; from_suite: string; to_suite: string; new_session_id: string; old_zeroized: boolean; transcript_fp: string }
  | { type: "suite_switch_rejected"; from_suite: string; to_suite: string; reason: string }
  | { type: "rekey_requested"; suite: string; by: string }
  | { type: "rekey_completed"; suite: string; new_session_id: string; transcript_fp: string }
  | { type: "handshake_step"; purpose: "rekey" | "suite_switch"; step: number; msg: "M1" | "M2" | "M3"; dir: "up" | "down"; size_b: number; ops: Array<{ op: string; ms: number; provenance: string }>; verified: boolean; transcript_fp: string }
  | { type: "recovery_step"; phase: "alert" | "isolate" | "zeroize" | "sos" | "ack" | "rekey" | "resume"; step: string; label: string; ok: boolean | null; detail: Record<string, unknown> }
  | ({ type: "recovery_summary" } & RecoverySummary)
  | { type: "sos_sent"; attempt: number; size_b: number; fragments: number; mtu_b: number; auth: string; counter: number; channel: string; backoff_s: number | null }
  | { type: "sos_acked"; attempt: number; ack_size_b: number; rtt_s: number; verified: boolean; identity_ok: boolean; replay_ok: boolean }
  | { type: "hndl_result"; suite: string; oracle: string; frames_captured: number; bytes_captured: number; frames_decrypted: number; components: Array<{ name: string; role: string; broken_by_oracle: boolean }>; outcome: "decrypted" | "sealed"; plaintext_samples: string[] }
  | { type: "scenario_step"; scenario: string; step_idx: number; total: number; label: string; caption: string }
  | { type: "scenario_completed"; scenario: string; status: string; steps_done: number }
  | { type: "hil_link_status"; agent_id: string; connected: boolean; rtt_ms: number | null; emulated_delay_ms: number; loss_pct: number; bw_kbps: number; frames_relayed: number };

export type EventType = EventData["type"];

export interface EventEnvelope extends EnvelopeBase {
  type: EventType;
  data: EventData;
}

export interface Ring<T> {
  items: T[];
  head: number;
  cap: number;
}
