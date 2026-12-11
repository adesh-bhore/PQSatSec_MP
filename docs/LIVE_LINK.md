# Live Link Twin — laptop = ground station, phone = satellite

## What it is
A hardware-in-the-loop mode: a real phone opens the **Satellite Agent** page
(`/satellite`) and the backend relays the actual sealed frame bytes to it
through a **space-link emulator** (delay / packet loss / bandwidth from the
selected link preset), while the phone streams **real telemetry** (battery
API, GPS, device orientation) back into the simulation as
`telemetry_received … provenance="measured"`.

The stage shows it live: `LIVE LINK TWIN: REAL DEVICE · EMULATED RF`.

## Demo setup (same Wi-Fi)

1. Laptop: `python -m pqsatsec serve` then `npm run dev` (see README).
2. Find your laptop's LAN IP, e.g. `ipconfig` / `ip addr` → `192.168.x.y`.
3. Phone browser opens `http://192.168.x.y:5173/satellite`.
4. Green **ONLINE** + agent id = paired. Press **Start** on the laptop
   (Control page) → watch real downlink frames arrive on the phone.
5. Press the big red **SOS** button on the phone → the ground station
   screens run full auto-recovery (theater + Ops Console trace).

## Demo over the internet (different networks)

Expose the Vite dev server with an HTTPS tunnel; the phone uses the same URL:

```
cloudflared tunnel --url http://localhost:5173      # or: ngrok http 5173
```

Open `https://<tunnel-host>/satellite` on the phone. (WSS is used
automatically on https.)

## What is real vs emulated

| Real | Emulated / modelled |
|---|---|
| WebSocket path laptop ↔ phone (measured RTT shown) | RF delay, loss, bandwidth cap (link preset) |
| AES-256-GCM sealed frame bytes actually crossing the link | frame *content* comes from the simulator |
| phone battery %, GPS lat/lon, orientation (provenance: measured) | spacecraft orbit telemetry (provenance: simulated) |
| recovery triggered by the phone's SOS button | adversary & quantum oracle (modelled) |
