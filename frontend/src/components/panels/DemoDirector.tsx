/** Demo Director panel (Req 27). */
import { useEffect, useState } from "react";
import { api, type ScenarioInfo } from "../../lib/api";
import { useSel } from "../../lib/store";

export function DemoDirector() {
  const scenario = useSel((s) => s.scenario);
  const runActive = useSel((s) => s.run.state === "running");
  const [list, setList] = useState<ScenarioInfo[]>([]);
  const [name, setName] = useState("full_demo");

  useEffect(() => {
    void api.scenarios().then((r) => {
      setList(r.scenarios);
      if (r.scenarios.length) setName(r.scenarios[0].name);
    });
  }, []);

  return (
    <section className="panel" aria-label="Demo director">
      <h2>Demo Director</h2>
      <label className="dimtext" htmlFor="scn">Scenario</label>
      <select id="scn" value={name} onChange={(e) => setName(e.target.value)}>
        {list.map((s) => (
          <option key={s.name} value={s.name}>{s.name} — {s.description}</option>
        ))}
      </select>
      <div className="btns" style={{ marginTop: 8 }}>
        <button className="on" disabled={!runActive || scenario.running} onClick={() => void api.scenarioStart(name)}>▶ Auto Demo</button>
        <button className="red" disabled={!scenario.running} onClick={() => void api.scenarioAbort()}>Abort</button>
        <button disabled={!runActive} onClick={() => void api.hndl()}>☢ Q-Day</button>
      </div>
      {scenario.running && (
        <>
          <div className="row"><span>Progress</span><b>step {scenario.stepIdx} / {scenario.total}</b></div>
          {scenario.caption && <div className="dimtext" style={{ marginTop: 4 }}>“{scenario.caption}”</div>}
        </>
      )}
    </section>
  );
}
