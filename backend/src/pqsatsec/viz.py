"""Read-only recovery visualisation (REAL_DEMO_SPEC_v2 §8).

Headless `viz` process: event hub + one static page on :8080 that polls the
run's JSONL. THE recovery stage of the demo: the §6 eight-phase stepper is the
hero element, the trigger chain (attack → named rejects → detector score →
recovery) lights up live, and frame traffic animates along the link. No
control buttons — a spectator view.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>PQSAT-1 · recovery monitor</title>
<style>
  :root{--bg:#0b0e14;--card:#0d1117;--line:#21262d;--fg:#c9d1d9;--dim:#6e7681;
        --blue:#58a6ff;--purple:#d2a8ff;--red:#ff7b72;--amber:#e3b341;--green:#3fb950}
  body{background:var(--bg);color:var(--fg);font:12px/1.5 "SF Mono",Menlo,Consolas,monospace;margin:0;padding:14px}
  h1{font-size:15px;margin:0 0 2px;color:#e6edf3}
  .sub{color:var(--dim);font-size:10px;margin-bottom:10px}
  .strip{display:flex;gap:8px;align-items:stretch;margin-bottom:10px}
  .chain{flex:1;background:var(--card);border:1px solid var(--line);border-radius:8px;
         display:flex;align-items:center;gap:6px;padding:8px 10px}
  .chain .step{flex:1;text-align:center;border:1px solid var(--line);border-radius:6px;padding:6px 4px;opacity:.45;transition:.4s}
  .chain .step.lit{opacity:1;border-color:var(--amber);box-shadow:0 0 10px rgba(227,179,65,.25)}
  .chain .step.hot{border-color:var(--red);box-shadow:0 0 14px rgba(255,123,114,.4)}
  .chain .step.done{border-color:var(--green)}
  .chain .arrow{color:var(--dim);font-size:14px}
  .hero{background:linear-gradient(180deg,#141020,#0d1117);border:1px solid #3b2a55;border-radius:10px;
        padding:12px;margin-bottom:10px}
  .hero h2{margin:0 0 8px;font-size:13px;letter-spacing:.06em;color:#e9d5ff}
  .hero .state{font-size:13px;margin-bottom:10px}
  .phase{display:inline-flex;flex-direction:column;align-items:center;gap:2px;width:11.6%;
         border:1px solid var(--line);border-radius:8px;padding:8px 2px;background:#0b0e14;transition:.3s}
  .phase .n{font-size:10px;color:var(--dim)}
  .phase .name{font-size:11px;font-weight:700}
  .phase .sec{font-size:9px;color:var(--dim)}
  .phase.pending{opacity:.35}
  .phase.active{border-color:var(--amber);opacity:1;animation:pulse 1.2s infinite}
  .phase.done{border-color:var(--green);opacity:1}
  @keyframes pulse{50%{box-shadow:0 0 16px rgba(227,179,65,.5)}}
  .grid{display:grid;grid-template-columns:1.25fr 1fr 1fr;gap:10px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px;height:300px;overflow:auto}
  .card h2{font-size:11px;margin:0 0 8px;letter-spacing:.08em}
  .wire{position:relative;height:120px;background:#0a0d13;border:1px solid var(--line);border-radius:8px;overflow:hidden}
  .node{position:absolute;top:42px;border:1px solid var(--line);border-radius:8px;padding:8px 12px;background:#12181f;font-size:11px}
  .node.gs{left:14px;border-color:var(--blue);color:var(--blue)}
  .node.sat{right:14px;border-color:var(--purple);color:var(--purple)}
  .wireline{position:absolute;left:110px;right:110px;top:58px;height:2px;background:linear-gradient(90deg,var(--blue),var(--purple))}
  .wireline.back{top:74px;right:110px;left:110px;opacity:.5}
  .dot{position:absolute;width:7px;height:7px;border-radius:50%;top:55px}
  .dot.fwd{animation:gofwd 1.4s linear forwards}
  .dot.rev{animation:gorev 1.4s linear forwards;top:71px}
    @keyframes gofwd{from{left:110px}to{left:calc(100% - 117px)}}
  @keyframes gorev{from{left:calc(100% - 117px)}to{left:110px}}
  .dot.green{background:var(--green)}.dot.red{background:var(--red)}
  .dot.amber{background:var(--amber)}.dot.cyan{background:var(--blue)}
  .meter{position:relative;height:16px;background:#161b22;border-radius:8px;overflow:hidden;margin:6px 0 2px}
  .meter i{display:block;height:100%;background:linear-gradient(90deg,var(--green),var(--amber),var(--red));width:0;transition:.5s}
  .tick{position:absolute;top:0;bottom:0;width:1px;background:#8b949e}
  .row{padding:2px 6px;margin:2px 0;border-radius:4px;font-size:10px;white-space:pre-wrap}
  .INFO{background:#12181f}.WARN{background:#2a2008;color:var(--amber)}
  .CRIT,.ERROR{background:#2d1012;color:var(--red)}.TM{background:#0c1d2a}.TC{background:#0d2417}
  .SEC{background:#1d1430}.ALARM{background:#3d0d10;color:#ff9492}.ATTACK{background:#2d0f0a;color:var(--red)}
  .REJECT{background:#2d1012;color:var(--red)}
  .honesty{margin-top:10px;color:var(--dim);font-size:9px;border-top:1px solid var(--line);padding-top:6px}
  .badge{display:inline-block;border-radius:5px;padding:1px 7px;font-size:9px;border:1px solid var(--line)}
</style></head><body>
<h1>PQSAT-1 &middot; AUTONOMOUS SECURITY RECOVERY &mdash; live stage</h1>
<div class="sub">read-only spectator view &middot; fed by the event hub &middot; UTC &middot; refresh 1s &middot; no controls</div>

<div class="strip"><div class="chain">
  <div class="step" id="cA"><b>1 &middot; ATTACK</b><div id="cAv" class="sub">none yet</div></div>
  <div class="arrow">&rarr;</div>
  <div class="step" id="cB"><b>2 &middot; NAMED REJECTS</b><div id="cBv" class="sub">0 frames</div></div>
  <div class="arrow">&rarr;</div>
  <div class="step" id="cC"><b>3 &middot; DETECTOR SCORE</b><div id="cCv" class="sub">0 / 15</div></div>
  <div class="arrow">&rarr;</div>
  <div class="step" id="cD"><b>4 &middot; RECOVERY</b><div id="cDv" class="sub">armed</div></div>
</div></div>

<div class="hero">
  <h2>RECOVERY STAGE (spec &sect;6) &mdash; the main show</h2>
  <div class="state" id="recState">ARMED &mdash; waiting for a trigger. Recovery starts the moment the
    detector score reaches 15 (or an operator sends SAFE_MODE_ENTER) &mdash; <b>during</b> the attack, not after.</div>
  <div id="phases"></div>
</div>

<div class="grid">
  <div class="card" style="height:auto">
    <h2>LINK &mdash; EMULATED CHANNEL over UDP (traffic animation)</h2>
    <div class="wire" id="wire">
      <div class="node gs">[1] GROUND &middot; MCC</div>
      <div class="node sat">[2] SATELLITE &middot; OBC</div>
      <div class="wireline"></div><div class="wireline back"></div>
    </div>
    <div class="sub" style="margin-top:6px">green = GS&rarr;SAT &middot; cyan = SAT&rarr;GS &middot;
      <span style="color:var(--red)">red = attacker injection</span> &middot;
      <span style="color:var(--amber)">amber = recovery/SOS on backup</span></div>
  </div>
  <div class="card" style="height:auto">
    <h2>DETECTOR (weights/thresholds: placeholder)</h2>
    <div>score <b id="scoreNum">0</b> / 15 (compromised) &middot; suspect &ge; 5</div>
    <div class="meter"><i id="meterFill"></i>
      <div class="tick" style="left:33.3%"></div><div class="tick" style="left:100%"></div></div>
    <div class="sub">5 = SUSPECT (watch) &middot; 15 = COMPROMISED &rarr; autonomous recovery</div>
  </div>
  <div class="card" style="height:auto">
    <h2>ATTACK / REJECT FEED</h2>
    <div id="feed"></div>
  </div>
</div>

<div class="grid" style="margin-top:10px">
  <div class="card"><h2 style="color:var(--blue)">[1] GROUND MCC</h2><div id="gs"></div></div>
  <div class="card"><h2 style="color:var(--purple)">[2] SATELLITE OBC</h2><div id="sat"></div></div>
  <div class="card"><h2 style="color:var(--red)">[3] ATTACKER RED</h2><div id="atk"></div></div>
</div>

<div class="honesty">EMULATED CHANNEL over UDP &middot; QUANTUM ORACLE: MODELLED &middot;
zeroize: best-effort &middot; detector weights/thresholds: placeholder &middot;
timings: measured on this host &middot; energy: n/a &middot; this page has no controls</div>

<script>
const PHASES=[["ALERT","alert.score_breakdown"],["ISOLATE","isolate.channel_switch"],["ZEROIZE","keys erase"],
  ["SOS","backup lane 1.2 kbps"],["ACK","identity + replay checks"],["REKEY","M1-M2-M3 ladder"],
  ["PROOF","first verified TM"],["SUMMARY","measured seconds + bytes"]];
const st={seq:0,dots:0};
function esc(s){return (s||"").toString().replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]))}

function renderPhases(phases,recovering,summary){
  const el=document.getElementById("phases");
  let active=-1;
  if(recovering){for(let i=0;i<8;i++){if(!phases[i]){active=i;break}}}
  el.innerHTML=PHASES.map((p,i)=>{
    const d=phases[i]; const cls=d?"done":(active===i?"active":"pending");
    return `<div class="phase ${cls}"><div class="n">${i+1}/8</div><div class="name">${p[0]}</div>
      <div class="sec">${d?esc(d.sec||d.text||"done"):cls==="active"?"now":"-"}</div></div>`;
  }).join("");
  const rs=document.getElementById("recState");
  if(summary){
    rs.innerHTML=`<b style="color:var(--green)">RECOVERY COMPLETE</b> in ${esc(summary.durations_s&&summary.durations_s.total)} s (measured) &middot; trigger: ${esc(summary.attack_kind)} &middot; SOS ${esc(summary.sos_attempts)} attempt(s), ${esc(summary.bytes&&summary.bytes.sos)} B &middot; rekey ${esc(summary.bytes&&summary.bytes.rekey)} B &middot; energy n/a`;
  }else if(recovering&&active>=0){
    rs.innerHTML=`<b style="color:var(--amber)">RECOVERY IN PROGRESS &mdash; phase ${active+1}/8 ${PHASES[active][0]}</b> &mdash; started by: ${esc(st.trigger||"detector")}`;
  }else{
    rs.innerHTML=`ARMED &mdash; waiting for a trigger. Recovery starts the moment the detector score reaches 15 (or SAFE_MODE_ENTER) &mdash; <b>during</b> the attack, not after.`;
  }
}

function spawnDot(color,rev){
  if(st.dots>28)return; st.dots++;
  const w=document.getElementById("wire");
  const d=document.createElement("div");
  d.className="dot "+color+" "+(rev?"rev":"fwd");
  w.appendChild(d);
  d.addEventListener("animationend",()=>{d.remove();st.dots--});
}

let lastSeq=0, firstLoad=true;
async function tick(){
  try{
    const r=await fetch("/api/events"); const evs=await r.json();
    const cols={gs:[],sat:[],atk:[]}; const feed=[];
    const phases={}; let summary=null, recovering=false, trigger="";
    let score=0, attacks=0, rejects=0, lastReject="";
    for(const e of evs){
      const p=e.payload||{}; const t=e.event_type;
      if(p.score!==undefined&&p.score>score)score=p.score;
      if(t==="attack_launched"){attacks++;feed.push(["ATTACK",esc(p.attack_kind||"attack")]);}
      if(t==="frame_rejected"){rejects++;lastReject=esc(String(p.reason||"").slice(0,64));feed.push(["REJECT",lastReject]);}
      if(t==="recovery_triggered"){recovering=true;trigger=esc((p.trigger||"detector")+" · score "+p.score+" ≥ "+p.threshold);}
      if(t==="recovery_summary"){summary=p;recovering=false;}
      if(p.phase_i){phases[p.phase_i-1]={sec:p.seconds!==undefined?p.seconds+"s":"",
        text:p.label||p.attempt?(""+(p.label||("attempt "+p.attempt))):""};if(t!=="recovery_summary")recovering=true;}
      const origin=e.origin==="gs"?"gs":e.origin==="sat"?"sat":"atk";
      const cls=e.severity||p.severity||"INFO";
      const txt=`<div class="row ${esc(cls)}">${esc(e.t_utc||"")} ${esc(t)}: ${esc(JSON.stringify(p).slice(0,150))}</div>`;
      if(cols[origin])cols[origin].push(txt);
      // animation for NEW events only
      if(!firstLoad&&e.seq>st.seq){
        if(t==="frame_tx"&&origin==="gs")spawnDot(p.origin==="attacker"?"red":"green",false);
        else if(t==="frame_tx"&&origin==="sat")spawnDot(p.frame_type==="SOS"?"amber":"cyan",true);
        else if(t==="attack_launched")spawnDot("red",false);
      }
      if(e.seq>st.seq)st.seq=e.seq;
    }
    firstLoad=false;
    st.trigger=trigger;
    const phaseArr=[];for(let i=0;i<8;i++)phaseArr.push(phases[i]);
    renderPhases(phaseArr,recovering&&!summary,summary);
    document.getElementById("cAv").textContent=attacks?attacks+" launched":"none yet";
    document.getElementById("cBv").textContent=rejects+" rejects"+(lastReject?" · "+lastReject:"");
    document.getElementById("cCv").textContent=score+" / 15";
    document.getElementById("scoreNum").textContent=score;
    document.getElementById("meterFill").style.width=Math.min(100,score/15*100)+"%";
    ["cA","cB","cC"].forEach(id=>document.getElementById(id).classList.remove("hot"));
    if(attacks)document.getElementById("cA").classList.add("lit");
    if(rejects)document.getElementById("cB").classList.add("lit","hot");
    const cC=document.getElementById("cC");
    if(score>=15)cC.classList.add("lit","hot");else if(score>=5)cC.classList.add("lit");
    const cD=document.getElementById("cD");
    cD.classList.remove("lit","hot","done");
    if(summary)cD.classList.add("lit","done");else if(recovering)cD.classList.add("lit","hot");
    document.getElementById("cDv").textContent=summary?("complete · "+(summary.durations_s&&summary.durations_s.total)+"s")
      :(recovering?("IN PROGRESS — "+trigger):"armed");
    document.getElementById("feed").innerHTML=feed.slice(-30).map(f=>
      `<div class="row ${f[0]==="ATTACK"?"ATTACK":"REJECT"}">${f[0]}: ${f[1]}</div>`).join("")||"<div class='row'>nothing yet</div>";
    for(const k of ["gs","sat","atk"])document.getElementById(k).innerHTML=cols[k].slice(-70).join("");
  }catch(err){ /* hub not up yet */ }
}
tick(); setInterval(tick,1000);
</script></body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    run_id = "demo"

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        if self.path.startswith("/favicon"):
            self.send_response(204)
            self.end_headers()
            return
        if self.path.startswith("/api/events"):
            path = Path("runs") / self.run_id / "events.jsonl"
            evs = []
            if path.exists():
                with path.open() as fh:
                    for line in fh:
                        try:
                            evs.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
            body = json.dumps(evs[-800:]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_viz(run_id: str = "demo", port: int = 8080) -> None:
    _Handler.run_id = run_id

    def _hub() -> None:
        import asyncio

        async def go():
            from .eventhub import EventHub, run_hub
            hub = EventHub(run_id)
            await run_hub(hub)
            await asyncio.Event().wait()

        asyncio.run(go())

    threading.Thread(target=_hub, daemon=True).start()

    # bind 127.0.0.1 only (avoids firewall/proxy interception), and if the
    # port is owned by ANOTHER program (that is what asks for a username /
    # password!) automatically fall through to a free one.
    srv = None
    chosen = port
    for cand in (port, 8765, 8899, 9001, 9123):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", cand), _Handler)
            chosen = cand
            break
        except OSError:
            print(f"[viz] port {cand} is already taken by another program - trying next...")
    if srv is None:
        print("[viz] no free port found - pass --port <n> explicitly")
        return
    url = f"http://127.0.0.1:{chosen}"
    try:
        (Path("runs") / run_id).mkdir(parents=True, exist_ok=True)
        (Path("runs") / run_id / "viz_url.txt").write_text(url)
    except OSError:
        pass
    print("[viz] event hub + recovery stage monitor")
    print(f"[viz] OPEN THIS EXACT URL: {url}   (run {run_id}, no controls)")
    print("[viz] NOTE: if a browser ever asks for a username/password, that is NOT")
    print("[viz] this page - some other program owns that port. Use the URL above.")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
