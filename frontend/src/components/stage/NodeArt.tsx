/** Placeholder node art (satellite / ground station / attacker) — SVG, no .glb
 *  requests (Req 45.1/13.11). Meaningful alt text on every image. */
export function SatelliteArt({ ring }: { ring: string }) {
  return (
    <svg viewBox="0 0 200 140" role="img" aria-label="Satellite node (placeholder art)">
      <defs>
        <linearGradient id="gp" x1="0" x2="1">
          <stop offset="0" stopColor="#1e3a8a" />
          <stop offset="1" stopColor="#3b82f6" />
        </linearGradient>
        <linearGradient id="gb" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#f3f4f6" />
          <stop offset="1" stopColor="#9ca3af" />
        </linearGradient>
        <g id="pn">
          <rect x="4" y="46" width="62" height="48" fill="url(#gp)" stroke="#93c5fd" strokeWidth="0.7" />
          <path d="M19 46v48M34 46v48M50 46v48M4 62h62M4 78h62" stroke="#93c5fd" strokeWidth="0.5" />
        </g>
      </defs>
      <use href="#pn" />
      <use href="#pn" x="130" />
      <path d="M66 70h4M130 70h4" stroke="#9ca3af" strokeWidth="3" />
      <rect x="70" y="40" width="60" height="60" rx="6" fill="url(#gb)" stroke="#6b7280" />
      <circle cx="100" cy="70" r="9" fill="#0ea5e9" stroke="#075985" />
      <path d="M100 40v-9" stroke="#9ca3af" strokeWidth="2" />
      <ellipse cx="100" cy="26" rx="15" ry="6" fill="#e5e7eb" stroke="#6b7280" />
      <rect x="72" y="46" width="56" height="9" rx="2" fill="#fbbf24" opacity="0.85" />
      <circle className="blink" cx="100" cy="58" r="2.2" fill="#ef4444" />
      <circle cx="100" cy="70" r="34" fill="none" stroke={ring} strokeWidth="3" opacity="0.85" />
    </svg>
  );
}

export function GroundArt() {
  return (
    <svg viewBox="0 0 200 140" role="img" aria-label="Ground station node (placeholder art)">
      <defs>
        <radialGradient id="gd" cx="0.4" cy="0.4">
          <stop offset="0" stopColor="#f3f4f6" />
          <stop offset="1" stopColor="#9ca3af" />
        </radialGradient>
      </defs>
      <rect x="20" y="124" width="160" height="8" fill="#1f2937" />
      <rect x="88" y="80" width="24" height="46" fill="#6b7280" />
      <g transform="rotate(-35 100 64)">
        <ellipse cx="100" cy="60" rx="54" ry="22" fill="url(#gd)" stroke="#6b7280" />
      </g>
      <path d="M100 62L62 26" stroke="#9ca3af" strokeWidth="3" />
      <circle cx="60" cy="24" r="5" fill="#fbbf24" />
      <rect x="28" y="108" width="40" height="18" fill="#374151" />
      <g transform="rotate(-35 100 64)" fill="none" stroke="#6b7280" strokeWidth="0.6">
        <ellipse cx="100" cy="60" rx="30" ry="12" />
        <path d="M46 60h108M100 38v44" />
      </g>
      <rect x="34" y="114" width="6" height="5" fill="#fde68a" />
      <rect x="46" y="114" width="6" height="5" fill="#fde68a" />
      <circle className="blink" cx="100" cy="82" r="2.5" fill="#ef4444" />
    </svg>
  );
}

export function AttackerArt({ active }: { active: boolean }) {
  return (
    <svg viewBox="0 0 40 40" role="img" aria-label="Modelled adversary node" style={active ? { filter: "drop-shadow(0 0 10px #ef4444)" } : { opacity: 0.65 }}>
      <circle cx="20" cy="20" r="17" fill="#450a0a" stroke="#ef4444" strokeWidth="2" />
      <path d="M8 20q12-12 24 0q-12 12-24 0z" fill="none" stroke="#fca5a5" strokeWidth="2" />
      <circle cx="20" cy="20" r="4" fill="#ef4444" />
    </svg>
  );
}
