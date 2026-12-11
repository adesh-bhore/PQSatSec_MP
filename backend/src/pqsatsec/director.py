"""Demo Director: scripted scenario execution on the simulation clock
(Requirement 5). Steps run on t_sim for determinism; captions surface on the
Link Theater; scenario_step/scenario_completed events bookend the run."""
from __future__ import annotations

import asyncio
from typing import Optional

from .config import ScenarioDef
from .sim import SimulationRun


class DemoDirector:
    def __init__(self, sim: SimulationRun, scenario: ScenarioDef):
        self.sim = sim
        self.scenario = scenario
        self.task: Optional[asyncio.Task] = None
        self.aborted = False
        self.step_idx = 0

    def start(self) -> None:
        self.task = asyncio.create_task(self._run())

    def abort(self) -> None:
        self.aborted = True

    async def _run(self) -> None:
        steps = self.scenario.parsed_steps()
        total = len(steps)
        for idx, step in enumerate(steps):
            if self.aborted or not self.sim.running:
                self._completed("aborted", idx)
                return
            self.step_idx = idx
            label = getattr(step, "label", "") or step.do
            caption = getattr(step, "caption", "") or ""
            self.sim.emit("director", "scenario_step", {
                "type": "scenario_step",
                "scenario": self.scenario.name,
                "step_idx": idx + 1,
                "total": total,
                "label": label,
                "caption": caption,
            })
            ok = await self._exec(step)
            if ok is False and self.aborted:
                self._completed("aborted", idx + 1)
                return
        self._completed("ok", total)

    def _completed(self, status: str, done: int) -> None:
        self.sim.emit("director", "scenario_completed", {
            "type": "scenario_completed",
            "scenario": self.scenario.name,
            "status": status,
            "steps_done": done,
        })

    async def _exec(self, step) -> Optional[bool]:
        do = step.do
        if do == "wait_sim_s":
            await self.sim.sleep(step.seconds)
        elif do == "wait_for_fsm":
            waited = 0.0
            while self.sim.fsm.state != step.state:
                if self.aborted or not self.sim.running:
                    return False
                if waited >= step.timeout_s:
                    return True  # move on; never fake the state
                await self.sim.sleep(0.25)
                waited += 0.25
        elif do == "set_suite":
            self.sim.switch_suite(step.suite, by="scenario")
            # wait for completion or rejection
            waited = 0.0
            while self.sim.switching and waited < 15.0:
                await self.sim.sleep(0.25)
                waited += 0.25
        elif do == "attack_start":
            params = {"rate_pps": step.rate_pps} if step.rate_pps else {}
            self.sim.attack(step.kind, "start", params, by="scenario")
        elif do == "attack_stop":
            if step.kind == "all":
                self.sim.stop_all_attacks(by="scenario")
            else:
                self.sim.attack(step.kind, "stop", by="scenario")
        elif do == "qday":
            self.sim.run_qday()
        elif do == "caption":
            await self.sim.sleep(step.seconds)
        return True
