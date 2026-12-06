export function LogoMark({ size = 40 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden>
      <defs>
        <linearGradient id="lg-core" x1="12" y1="8" x2="52" y2="56" gradientUnits="userSpaceOnUse">
          <stop stopColor="#7dd3fc" />
          <stop offset="0.5" stopColor="#38bdf8" />
          <stop offset="1" stopColor="#6366f1" />
        </linearGradient>
        <linearGradient id="lg-edge" x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse">
          <stop stopColor="#38bdf8" stopOpacity="0.9" />
          <stop offset="1" stopColor="#6366f1" stopOpacity="0.55" />
        </linearGradient>
      </defs>

      {/* outer orbit ring */}
      <circle cx="32" cy="32" r="29" stroke="url(#lg-edge)" strokeWidth="1.4" opacity="0.55" />
      <circle cx="32" cy="32" r="23" stroke="url(#lg-edge)" strokeWidth="1" opacity="0.3" strokeDasharray="3 5" />

      {/* orbiting node */}
      <circle cx="55.5" cy="17.5" r="2.6" fill="#7dd3fc" className="glow-dot" />
      <circle cx="10" cy="47" r="1.8" fill="#6366f1" opacity="0.85" />

      {/* hexagon core */}
      <path
        d="M32 6.5 54 19.25v25.5L32 57.5 10 44.75v-25.5L32 6.5Z"
        stroke="url(#lg-edge)"
        strokeWidth="2.2"
        fill="rgba(14, 30, 52, 0.65)"
      />

      {/* signal pulse bars */}
      <path d="M22 38.5v-7" stroke="url(#lg-core)" strokeWidth="3.4" strokeLinecap="round" />
      <path d="M29.5 41v-12" stroke="url(#lg-core)" strokeWidth="3.4" strokeLinecap="round" opacity="0.8" />
      <path d="M37 38.5v-7" stroke="url(#lg-core)" strokeWidth="3.4" strokeLinecap="round" opacity="0.6" />
      <path d="M44.5 35v-4.5" stroke="url(#lg-core)" strokeWidth="3.4" strokeLinecap="round" opacity="0.45" />

      {/* rising scan pulse */}
      <path
        d="M20 46.5c4-7 8-7 12 0s8 7 12 0"
        stroke="#7dd3fc"
        strokeWidth="1.6"
        strokeLinecap="round"
        opacity="0.75"
        fill="none"
      />
    </svg>
  );
}

export function LogoLockup({
  size = 40,
  compact = false,
  light = false,
}: {
  size?: number;
  compact?: boolean;
  light?: boolean;
}) {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="relative">
        <LogoMark size={size} />
      </div>
      {!compact && (
        <div className="leading-tight">
          <div
            className={`text-xl font-extrabold tracking-[0.18em] ${light ? "text-white" : "text-ink-0"}`}
          >
            SMAHG
          </div>
          <div className="text-[10px] tracking-[0.3em] text-accent font-semibold">
            XDR · DFIR
          </div>
        </div>
      )}
    </div>
  );
}