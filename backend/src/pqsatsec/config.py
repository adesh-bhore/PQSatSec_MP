"""Configuration loading: suites, profiles, links, scenarios (Req 46.1-46.4).

Parsing then pretty-printing then parsing yields an equivalent object.
Unknown keys are rejected (Req 5.2).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field

CONFIG_DIR = Path(__file__).resolve().parents[2] / "configs"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SuiteDef(_Strict):
    id: str
    label: str
    klass: Literal["classical", "pq", "hybrid"]
    kem: str
    sig: str
    aead: str = "AES-256-GCM"
    kdf: str = "HKDF-SHA256"
    provenance: str = "fips-203/204 sizes; handshake ≈ spec constants + 16B header"
    ram_kib: int = 24
    allowed_runtime_switch: list[str] = Field(default_factory=list)
    components: list[dict[str, str]] = Field(default_factory=list)


class ProfileDef(_Strict):
    id: str
    class_: Literal["high", "medium", "constrained"] = Field(alias="class")
    ram_kib: int
    cpu_mhz: int
    label: str

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class LinkDef(_Strict):
    id: str
    label: str
    rate_kbps: float
    one_way_delay_ms: float
    loss_pct: float
    mtu_b: int
    anim_scale: float = 1.0
    note: str = ""


class WaitSim(_Strict):
    do: Literal["wait_sim_s"]
    seconds: float
    label: str = ""
    caption: str = ""


class WaitFsm(_Strict):
    do: Literal["wait_for_fsm"]
    state: Literal["NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"]
    timeout_s: float = 60.0
    label: str = ""
    caption: str = ""


class SetSuite(_Strict):
    do: Literal["set_suite"]
    suite: str
    label: str = ""
    caption: str = ""


class AttackStart(_Strict):
    do: Literal["attack_start"]
    kind: Literal["passive", "replay", "tamper", "inject", "dos"]
    rate_pps: Optional[float] = None
    label: str = ""
    caption: str = ""


class AttackStop(_Strict):
    do: Literal["attack_stop"]
    kind: Literal["passive", "replay", "tamper", "inject", "dos", "all"]
    label: str = ""
    caption: str = ""


class QDay(_Strict):
    do: Literal["qday"]
    label: str = ""
    caption: str = ""


class Caption(_Strict):
    do: Literal["caption"]
    caption: str
    seconds: float = 4.0
    label: str = ""


Step = Union[WaitSim, WaitFsm, SetSuite, AttackStart, AttackStop, QDay, Caption]


class ScenarioDef(_Strict):
    name: str
    description: str
    seed: int = 42
    suite: str = "C1"
    profile: str = "B"
    link: str = "link_100kbps_leo"
    steps: list[dict[str, Any]] = Field(default_factory=list)

    def parsed_steps(self) -> list[Step]:
        out: list[Step] = []
        for s in self.steps:
            out.append(_parse_step(s))
        return out


def _parse_step(s: dict[str, Any]) -> Step:
    mapping = {
        "wait_sim_s": WaitSim,
        "wait_for_fsm": WaitFsm,
        "set_suite": SetSuite,
        "attack_start": AttackStart,
        "attack_stop": AttackStop,
        "qday": QDay,
        "caption": Caption,
    }
    do = s.get("do")
    if do not in mapping:
        raise ValueError(f"unknown scenario step {do!r}")
    return mapping[do].model_validate(s)  # extra keys -> ValidationError (Req 5.2)


# ------------------------------------------------------------------ loading

def _read_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_suites() -> dict[str, SuiteDef]:
    raw = _read_yaml(CONFIG_DIR / "suites.yaml")
    suites = [SuiteDef.model_validate(s) for s in raw["suites"]]
    return {s.id: s for s in suites}


def load_profiles() -> dict[str, ProfileDef]:
    raw = _read_yaml(CONFIG_DIR / "profiles.yaml")
    profs = [ProfileDef.model_validate(p) for p in raw["profiles"]]
    return {p.id: p for p in profs}


def load_links() -> dict[str, LinkDef]:
    raw = _read_yaml(CONFIG_DIR / "links.yaml")
    links = [LinkDef.model_validate(l) for l in raw["links"]]
    return {l.id: l for l in links}


def load_scenarios() -> dict[str, ScenarioDef]:
    out: dict[str, ScenarioDef] = {}
    for p in sorted((CONFIG_DIR / "scenarios").glob("*.yaml")):
        sc = ScenarioDef.model_validate(_read_yaml(p))
        sc.parsed_steps()  # validate steps eagerly
        out[sc.name] = sc
    return out


# ------------------------------------------------------------------ pretty printer (Req 46.3)

def pretty_print(model: BaseModel) -> str:
    """Format a Pydantic config model back to valid YAML."""
    data = model.model_dump(by_alias=True, exclude_none=False)
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def round_trip_ok(model: BaseModel) -> bool:
    """parse -> print -> parse equivalence (Req 46.4)."""
    text = pretty_print(model)
    cls = type(model)
    again = cls.model_validate(yaml.safe_load(text))
    return again.model_dump(by_alias=True) == model.model_dump(by_alias=True)
