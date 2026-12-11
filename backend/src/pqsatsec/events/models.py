"""Event contract for PQ-SatSec (Requirement 1).

Every event is an ``EventEnvelope``: v, seq, run_id, t_wall, t_sim, source, type, data.
All data models live here as a discriminated union on ``type`` (Req 1.4).
The JSON Schema for all event types is exported via ``python -m pqsatsec schema``
(Req 1.5). Events never carry key bytes, shared secrets or private material.
"""
from __future__ import annotations

import json
from typing import Annotated, Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

EVENT_SCHEMA_VERSION = 1

Source = Literal[
    "sim",
    "detector",
    "recovery",
    "director",
    "attacker",
    "sat_agent",
    "hil",
    "ground",
    "cli",
    "conformance",
    "bench",
]

SuiteId = str  # e.g. "C1", "P2", "H1" — free-form per configs/suites.yaml
ProfileId = str  # "A" | "B" | "C"
LinkId = str


# ---------------------------------------------------------------- envelopes

class EventEnvelope(BaseModel):
    """Transport wrapper. `data` is validated per `type` via :func:`validate_event`."""

    model_config = ConfigDict(extra="forbid")

    v: int = EVENT_SCHEMA_VERSION
    seq: int = Field(ge=0)
    run_id: str
    t_wall: float
    t_sim: float = Field(ge=0.0)
    source: Source
    type: str
    data: dict[str, Any]

    @field_validator("type")
    @classmethod
    def _type_not_empty(cls, v: str) -> str:
        if not v:
            raise ValueError("type must be non-empty")
        return v


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _FrameFields(_Base):
    frame_id: int
    frame_type: Literal["TM", "TC", "HS", "SOS", "HEARTBEAT"]
    dir: Literal["up", "down"]
    size_b: int
    channel: Literal["primary", "backup"]
    origin: Literal["legit", "attacker"]
    session_id: str
    counter: int
    suite: SuiteId
    preview_hex: str
    truncated: bool


# ---------------------------------------------------------------- data models

class RunStartedData(_Base):
    type: Literal["run_started"]
    suite: SuiteId
    profile: ProfileId
    link: LinkId
    seed: int
    speed: float
    scenario: Optional[str] = None
    hil: bool = False


class RunStoppedData(_Base):
    type: Literal["run_stopped"]
    reason: str


class StatusSnapshotData(_Base):
    type: Literal["status_snapshot"]
    state: Literal["idle", "running", "stopping"]
    fsm_state: Literal["NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"]
    suite: SuiteId
    profile: ProfileId
    link: LinkId
    seed: int
    speed: float
    session_id: str
    keys: Literal["ACTIVE", "ZEROIZED", "REKEYING", "SWITCHING"]
    channel: Literal["primary", "backup"]
    counters: dict[str, int]  # tx, rx, dropped, rejected, frames_rejected_during
    detector: dict[str, float]  # score, threshold_suspect, threshold_compromised, window_s
    attacks: list[str]
    rekey_margin_pct: float
    run_id: str


class FrameTxData(_FrameFields):
    type: Literal["frame_tx"]


class FrameRxData(_FrameFields):
    type: Literal["frame_rx"]
    latency_ms: float
    verified: Literal[True] = True


class FrameRejectedData(_FrameFields):
    type: Literal["frame_rejected"]
    reason: Literal[
        "replay_reject",
        "aead_fail",
        "sig_verify_fail",
        "unexpected_handshake",
        "rate_limited",
        "downgrade",
        "suite_mismatch",
    ]
    weight: float


class FrameDroppedData(_FrameFields):
    type: Literal["frame_dropped"]
    reason: Literal["loss", "congestion", "rate_limit"]


class FrameBatchData(_Base):
    type: Literal["frame_batch"]
    count: int
    frames: list[dict[str, Any]]


class TelemetryReceivedData(_Base):
    type: Literal["telemetry_received"]
    altitude_km: Optional[float] = None
    velocity_kms: Optional[float] = None
    lat_deg: Optional[float] = None
    lon_deg: Optional[float] = None
    temperature_c: Optional[float] = None
    battery_pct: Optional[float] = None
    cpu_pct: Optional[float] = None
    mem_kib: Optional[int] = None
    source_label: str = "sim"
    provenance: Literal["simulated", "measured"] = "simulated"


class FsmTransitionData(_Base):
    type: Literal["fsm_transition"]
    from_state: Literal["NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"]
    to_state: Literal["NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"]
    reason: str
    score: float


class DetectorSignalData(_Base):
    type: Literal["detector_signal"]
    score: float
    threshold_suspect: float
    threshold_compromised: float
    window_s: float
    signals: list[dict[str, Any]]  # {signal, count, weight, contrib}
    offending: list[dict[str, Any]]  # {frame_id, reason, size_b}


class AttackStartedData(_Base):
    type: Literal["attack_started"]
    kind: Literal["passive", "replay", "tamper", "inject", "dos"]
    params: dict[str, Any] = Field(default_factory=dict)
    by: Literal["operator", "scenario"] = "operator"


class AttackStoppedData(_Base):
    type: Literal["attack_stopped"]
    kind: Literal["passive", "replay", "tamper", "inject", "dos"]
    by: Literal["operator", "scenario"] = "operator"


class KeysZeroizedData(_Base):
    type: Literal["keys_zeroized"]
    reason: Literal["suite_switch", "compromise", "operator", "rekey"]
    session_id: str
    items: list[str]
    verified_zero: bool
    best_effort: bool = True


class SuiteSwitchRequestedData(_Base):
    type: Literal["suite_switch_requested"]
    from_suite: SuiteId
    to_suite: SuiteId
    by: Literal["operator", "scenario"] = "operator"


class SuiteSwitchCompletedData(_Base):
    type: Literal["suite_switch_completed"]
    from_suite: SuiteId
    to_suite: SuiteId
    new_session_id: str
    old_zeroized: bool
    transcript_fp: str


class SuiteSwitchRejectedData(_Base):
    type: Literal["suite_switch_rejected"]
    from_suite: SuiteId
    to_suite: SuiteId
    reason: Literal[
        "fsm_state_not_normal",
        "not_allowed",
        "ram_cap",
        "suite_mismatch",
        "handshake_failed",
    ]


class RekeyRequestedData(_Base):
    type: Literal["rekey_requested"]
    suite: SuiteId
    by: Literal["operator", "scenario"] = "operator"


class RekeyCompletedData(_Base):
    type: Literal["rekey_completed"]
    suite: SuiteId
    new_session_id: str
    transcript_fp: str


class HandshakeStepData(_Base):
    type: Literal["handshake_step"]
    purpose: Literal["rekey", "suite_switch"]
    step: int  # 1..3
    msg: Literal["M1", "M2", "M3"]
    dir: Literal["up", "down"]
    size_b: int
    ops: list[dict[str, Any]]  # {op, ms, provenance}
    verified: bool
    transcript_fp: str


class RecoveryStepData(_Base):
    type: Literal["recovery_step"]
    phase: Literal["alert", "isolate", "zeroize", "sos", "ack", "rekey", "resume"]
    step: str  # machine id, e.g. "alert.score_breakdown"
    label: str  # human text
    ok: Optional[bool] = None  # null while in progress
    detail: dict[str, Any] = Field(default_factory=dict)


class RecoverySummaryData(_Base):
    type: Literal["recovery_summary"]
    attack_kind: str
    suite_before: SuiteId
    suite_after: SuiteId
    t: dict[str, Optional[float]]  # attack_start, suspect, compromised, zeroized, sos_first, sos_ack, rekey_start, normal
    durations_s: dict[str, float]  # detect, zeroize, sos, rekey, total
    sos_attempts: int
    bytes: dict[str, int]  # sos_up, sos_down, rekey_up, rekey_down
    frames_rejected_during: int
    energy_mj_est: Optional[float] = None
    provenance: dict[str, str]  # timing="simulated", energy="estimated"|"not_available"


class SosSentData(_Base):
    type: Literal["sos_sent"]
    attempt: int
    size_b: int
    fragments: int
    mtu_b: int
    auth: str
    counter: int
    channel: Literal["primary", "backup"]
    backoff_s: Optional[float] = None


class SosAckedData(_Base):
    type: Literal["sos_acked"]
    attempt: int
    ack_size_b: int
    rtt_s: float
    verified: bool
    identity_ok: bool
    replay_ok: bool


class HndlResultData(_Base):
    type: Literal["hndl_result"]
    suite: SuiteId
    oracle: str  # "modelled_escrow"
    frames_captured: int
    bytes_captured: int
    frames_decrypted: int
    components: list[dict[str, Any]]  # {name, role, broken_by_oracle}
    outcome: Literal["decrypted", "sealed"]
    plaintext_samples: list[str] = Field(default_factory=list)

    @field_validator("plaintext_samples")
    @classmethod
    def _bounded_samples(cls, v: list[str]) -> list[str]:
        if len(v) > 3:
            raise ValueError("plaintext_samples must hold <= 3 samples")
        for s in v:
            if len(s) > 120:
                raise ValueError("plaintext samples must be <= 120 chars")
        return v


class ScenarioStepData(_Base):
    type: Literal["scenario_step"]
    scenario: str
    step_idx: int
    total: int
    label: str
    caption: str


class ScenarioCompletedData(_Base):
    type: Literal["scenario_completed"]
    scenario: str
    status: Literal["ok", "aborted", "error"]
    steps_done: int


class HilLinkStatusData(_Base):
    type: Literal["hil_link_status"]
    agent_id: str
    connected: bool
    rtt_ms: Optional[float] = None
    emulated_delay_ms: float
    loss_pct: float
    bw_kbps: float
    frames_relayed: int


# ---------------------------------------------------------------- unions

AnyEvent = Annotated[
    Union[
        RunStartedData,
        RunStoppedData,
        StatusSnapshotData,
        FrameTxData,
        FrameRxData,
        FrameRejectedData,
        FrameDroppedData,
        FrameBatchData,
        TelemetryReceivedData,
        FsmTransitionData,
        DetectorSignalData,
        AttackStartedData,
        AttackStoppedData,
        KeysZeroizedData,
        SuiteSwitchRequestedData,
        SuiteSwitchCompletedData,
        SuiteSwitchRejectedData,
        RekeyRequestedData,
        RekeyCompletedData,
        HandshakeStepData,
        RecoveryStepData,
        RecoverySummaryData,
        SosSentData,
        SosAckedData,
        HndlResultData,
        ScenarioStepData,
        ScenarioCompletedData,
        HilLinkStatusData,
    ],
    Field(discriminator="type"),
]

# Events that must never be coalesced into frame_batch (Req 3.9).
SECURITY_EVENT_TYPES = frozenset(
    {
        "fsm_transition",
        "detector_signal",
        "keys_zeroized",
        "sos_sent",
        "sos_acked",
        "rekey_requested",
        "rekey_completed",
        "handshake_step",
        "recovery_step",
        "recovery_summary",
        "attack_started",
        "attack_stopped",
        "suite_switch_requested",
        "suite_switch_completed",
        "suite_switch_rejected",
        "hndl_result",
    }
)

COALESCABLE_EVENT_TYPES = frozenset({"frame_tx", "frame_rx", "frame_dropped"})


def validate_event(data: dict[str, Any]) -> Any:
    """Validate a ``data`` payload against its discriminated model (Req 1.3/1.6)."""
    from pydantic import TypeAdapter

    return TypeAdapter(AnyEvent).validate_python(data)


def parse_event(envelope: dict[str, Any]) -> EventEnvelope:
    """Parse + validate a full wire envelope and its data."""
    env = EventEnvelope.model_validate(envelope)
    validate_event(env.data)
    if env.data.get("type") != env.type:
        raise ValueError(f"envelope.type {env.type!r} != data.type {env.data.get('type')!r}")
    return env


def export_schema() -> str:
    """JSON Schema for every event type (Req 1.5)."""
    from pydantic import TypeAdapter

    schema = TypeAdapter(AnyEvent).json_schema()
    schema["$id"] = "https://pqsatsec.local/schema/events.schema.json"
    schema["title"] = "PQ-SatSec event data models (discriminated on type)"
    return json.dumps(schema, indent=2, sort_keys=True)
