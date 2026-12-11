/** FSM Timeline drawer (Req 28): Recharts — FSM state band + detector score
 *  with threshold lines and event markers, ≤4 Hz updates. */
import { useMemo, useState } from "react";
import {
  Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { useSel } from "../../lib/store";
import { FSM_COLORS } from "../../lib/uiThresholds";

export function FsmTimeline() {
  const detector = useSel((s) => s.detector);
  const [range, setRange] = useState(120);

  const data = useMemo(() => {
    const hist = detector.history;
    if (!hist.length) return [];
    const t1 = hist[hist.length - 1].t;
    const t0 = t1 - range;
    return hist
      .filter((p) => p.t >= t0)
      .map((p) => ({ t: Number((p.t - t1).toFixed(1)), score: p.score, state: p.state }));
  }, [detector.history, range]);

  const markers = useMemo(() => {
    const hist = detector.history;
    const t1 = hist.length ? hist[hist.length - 1].t : 0;
    return detector.markers.filter((m) => m.t >= t1 - range).slice(-30);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detector.markers.length, range]);

  return (
    <div aria-label="FSM timeline">
      <div className="btns" style={{ marginBottom: 6 }}>
        {[60, 120, 300].map((r) => (
          <button key={r} className={range === r ? "on" : ""} onClick={() => setRange(r)}>
            {r}s
          </button>
        ))}
        <span className="dimtext" style={{ alignSelf: "center" }}>sim time · top band = FSM state · dashed = thresholds</span>
      </div>
      <div style={{ display: "flex", height: 14, borderRadius: 4, overflow: "hidden", marginBottom: 4 }}>
        {data.map((p, i) => (
          <div key={i} style={{ flex: 1, background: FSM_COLORS[p.state] ?? "#333", opacity: 0.85 }} title={p.state} />
        ))}
      </div>
      <ResponsiveContainer width="100%" height={160}>
        <AreaChart data={data} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
          <CartesianGrid strokeDasharray="2 4" stroke="#1f2a40" />
          <XAxis dataKey="t" stroke="#8a9ab3" tick={{ fontSize: 9 }} />
          <YAxis stroke="#8a9ab3" tick={{ fontSize: 9 }} />
          <Tooltip
            contentStyle={{ background: "#0d1424", border: "1px solid #1f2a40", fontSize: 11 }}
            labelFormatter={(l) => `${l}s`}
            formatter={(v: number | string, _n, item) => [
              `${v}  [signals: ${(item?.payload?.state ?? "")}]`,
              "detector score",
            ]}
          />
          <ReferenceLine y={detector.suspect} stroke="#ca8a04" strokeDasharray="6 4" />
          <ReferenceLine y={detector.compromised} stroke="#ea580c" strokeDasharray="6 4" />
          <Area type="stepAfter" dataKey="score" stroke="#22d3ee" fill="#22d3ee33" strokeWidth={2} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
      <div className="dimtext" style={{ marginTop: 2 }}>
        markers:{" "}
        {markers.length
          ? markers.map((m, i) => (
              <span key={i} style={{ color: m.color, marginRight: 8 }}>
                {m.label}
              </span>
            ))
          : "attacks, zeroize, SOS, ACK, rekey…"}
      </div>
    </div>
  );
}
