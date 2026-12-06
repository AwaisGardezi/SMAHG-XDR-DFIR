import { useEffect, useRef } from "react";
import { LogoMark } from "./Logo";

/* ── Animated constellation / aurora canvas ─────────────────────────────── */
export function AuroraField({ className = "" }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    let raf = 0;
    let w = 0;
    let h = 0;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      w = parent.clientWidth;
      h = parent.clientHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize);

    const N = Math.min(90, Math.floor((w * h) / 16000) + 40);
    const nodes = Array.from({ length: N }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.28,
      vy: (Math.random() - 0.5) * 0.28,
      r: Math.random() * 1.6 + 0.6,
    }));

    let t = 0;
    const draw = () => {
      t += 0.005;
      ctx.clearRect(0, 0, w, h);

      for (const n of nodes) {
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < -20) n.x = w + 20;
        if (n.x > w + 20) n.x = -20;
        if (n.y < -20) n.y = h + 20;
        if (n.y > h + 20) n.y = -20;
      }

      // links
      ctx.lineWidth = 0.6;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i];
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < 150 * 150) {
            const alpha = (1 - Math.sqrt(d2) / 150) * 0.32;
            ctx.strokeStyle = `rgba(56, 189, 248, ${alpha})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }

      // nodes
      for (const n of nodes) {
        const pulse = 0.55 + 0.45 * Math.sin(t * 3 + n.x * 0.02);
        ctx.fillStyle = `rgba(125, 211, 252, ${pulse})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }
      raf = requestAnimationFrame(draw);
    };
    draw();
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return <canvas ref={ref} className={`pointer-events-none absolute inset-0 ${className}`} aria-hidden />;
}

/* ── Glowing orb ─────────────────────────────────────────────────────────── */
export function Orb({ className, style }: { className?: string; style?: React.CSSProperties }) {
  return (
    <div
      aria-hidden
      style={style}
      className={`absolute rounded-full blur-3xl pointer-events-none ${className ?? ""}`}
    />
  );
}

/* ── Rotating 3D pillar ring ─────────────────────────────────────────────── */
export type Pillar = {
  id: string;
  glyph: string;
  label: string;
  sub: string;
};

export function PillarRing3D({ pillars, radius = 190 }: { pillars: Pillar[]; radius?: number }) {
  const angle = 360 / pillars.length;
  const size = 172;
  return (
    <div className="scene-3d relative mx-auto" style={{ width: 560, height: 560 }}>
      {/* decorative counter-rotating dashed orbit */}
      <div
        aria-hidden
        className="absolute inset-0 rounded-full border border-dashed border-accent/15"
        style={{ animation: "spinY 44s linear infinite reverse" }}
      />
      <div
        aria-hidden
        className="absolute inset-0 rounded-full border border-accent/10"
        style={{ animation: "spinY 22s linear infinite" }}
      />
      <div
        aria-hidden
        className="absolute left-1/2 top-1/2 h-3 w-3 -ml-1.5 -mt-1.5 rounded-full bg-accent glow-dot anim-pulse-ring"
      />

      {/* rotating ring of pillar cards */}
      <div className="absolute inset-0 space-3d anim-spin-slow">
        {pillars.map((p, i) => (
          <div
            key={p.id}
            className="face-3d absolute left-1/2 top-1/2 glass glass-hover rounded-xl overflow-hidden"
            style={{
              width: size,
              height: 92,
              marginLeft: -size / 2,
              marginTop: -46,
              transform: `rotateY(${i * angle}deg) translateZ(${radius}px)`,
            }}
          >
            <div className="flex items-center gap-3 h-full px-4">
              <div className="text-2xl w-9 text-center text-accent shrink-0">{p.glyph}</div>
              <div className="leading-tight min-w-0">
                <div className="text-[13px] font-bold text-ink-0 tracking-wide truncate">{p.label}</div>
                <div className="text-[10.5px] text-ink-2 truncate">{p.sub}</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* center core */}
      <div className="absolute left-1/2 top-1/2 -ml-14 -mt-14 anim-float">
        <div className="relative">
          <div aria-hidden className="absolute -inset-8 rounded-full border border-accent/25 anim-pulse-ring" />
          <div
            aria-hidden
            className="absolute -inset-8 rounded-full bg-accent/10 blur-2xl anim-pulse-ring"
            style={{ animationDelay: "1.3s" }}
          />
          <LogoMark size={112} />
        </div>
      </div>
    </div>
  );
}

/* ── Mouse-parallax 3D stage ─────────────────────────────────────────────── */
export function Parallax3D({ children, strength = 10 }: { children: React.ReactNode; strength?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const onMove = (e: MouseEvent) => {
      const r = el.getBoundingClientRect();
      const px = (e.clientX - r.left) / r.width - 0.5;
      const py = (e.clientY - r.top) / r.height - 0.5;
      el.style.transform = `rotateY(${px * strength}deg) rotateX(${-py * strength}deg)`;
    };
    const onLeave = () => {
      el.style.transform = "";
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseleave", onLeave);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseleave", onLeave);
    };
  }, [strength]);
  return (
    <div className="scene-3d">
      <div ref={ref} className="transition-transform duration-300 ease-out will-change-transform space-3d">
        {children}
      </div>
    </div>
  );
}