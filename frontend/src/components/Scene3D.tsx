import { useEffect, useRef } from "react";

/* ══════════════════════════════════════════════════════════════════════════
   Scene3D — dependency-free software 3D.

   No WebGL, no three.js, no CDN: a perspective-projected wireframe sphere is
   rasterised on a 2D canvas. That matters for the product, not just for
   aesthetics — the platform has to look identical on an air-gapped exhibition
   host behind a strict CSP, and an analyst's evidence must never leak to a
   third-party renderer.

   The globe is an *evidence sphere*: nodes are indicators and ATT&CK
   techniques, the wireframe is the correlation surface, and the sweep is the
   analysis pass moving across the corpus. It is deliberately interactive —
   drag to rotate — because a 3D scene you can move is a scene a judge
   remembers.
   ══════════════════════════════════════════════════════════════════════════ */

const TAU = Math.PI * 2;

type Vec3 = { x: number; y: number; z: number };

type Anchor = { text: string; lat: number; lon: number; tone: "accent" | "violet" | "amber" };

const ANCHORS: Anchor[] = [
  { text: "T1059 · execution", lat: 24, lon: 18, tone: "accent" },
  { text: "T1547 · persistence", lat: -18, lon: 96, tone: "violet" },
  { text: "T1071 · c2", lat: 42, lon: 172, tone: "amber" },
  { text: "T1027 · obfuscation", lat: -44, lon: 240, tone: "accent" },
  { text: "T1566 · delivery", lat: 8, lon: 300, tone: "violet" },
];

const TONE: Record<Anchor["tone"], string> = {
  accent: "#22d3ee",
  violet: "#a78bfa",
  amber: "#fbbf24",
};

function fibonacciSphere(n: number): Vec3[] {
  const pts: Vec3[] = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < n; i++) {
    const y = 1 - (i / (n - 1)) * 2;
    const r = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = golden * i;
    pts.push({ x: Math.cos(theta) * r, y, z: Math.sin(theta) * r });
  }
  return pts;
}

const NODES = fibonacciSphere(240);

/** lat/lon (degrees) → unit vector */
function geo(lat: number, lon: number): Vec3 {
  const la = (lat * Math.PI) / 180;
  const lo = (lon * Math.PI) / 180;
  return { x: Math.cos(la) * Math.cos(lo), y: Math.sin(la), z: Math.cos(la) * Math.sin(lo) };
}

function rotate(v: Vec3, yaw: number, pitch: number): Vec3 {
  const cy = Math.cos(yaw);
  const sy = Math.sin(yaw);
  const cp = Math.cos(pitch);
  const sp = Math.sin(pitch);
  // yaw around Y, then pitch around X
  const x1 = v.x * cy - v.z * sy;
  const z1 = v.x * sy + v.z * cy;
  const y1 = v.y * cp - z1 * sp;
  const z2 = v.y * sp + z1 * cp;
  return { x: x1, y: y1, z: z2 };
}

export function ThreatGlobe3D({
  className = "",
  interactive = true,
}: {
  className?: string;
  interactive?: boolean;
}) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    let w = 0;
    let h = 0;
    let raf = 0;
    let last = 0;
    let yaw = 0.6;
    let pitch = -0.22;
    let velYaw = 0;
    let velPitch = 0;
    let dragging = false;
    let px = 0;
    let py = 0;

    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      w = parent.clientWidth;
      h = parent.clientHeight;
      canvas.width = Math.max(1, w * dpr);
      canvas.height = Math.max(1, h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    if (canvas.parentElement) ro.observe(canvas.parentElement);

    const draw = (t: number) => {
      const dt = Math.min(0.05, last ? (t - last) / 1000 : 0.016);
      last = t;

      if (!dragging && !reduce) {
        yaw += dt * 0.22 + velYaw;
        pitch += velPitch;
        velYaw *= 0.94;
        velPitch *= 0.9;
        pitch += (Math.max(-1.05, Math.min(1.05, pitch)) - pitch) * 0.06;
      }

      const cx = w / 2;
      const cy = h / 2;
      const R = Math.min(w, h) * 0.355;

      ctx.clearRect(0, 0, w, h);

      // ── ambient core glow ─────────────────────────────────────────────
      const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 1.55);
      glow.addColorStop(0, "rgba(34, 211, 238, 0.16)");
      glow.addColorStop(0.45, "rgba(34, 211, 238, 0.05)");
      glow.addColorStop(1, "rgba(8, 9, 12, 0)");
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, w, h);

      // Sphere body — a dark centre so front nodes read as lying on a surface.
      const body = ctx.createRadialGradient(cx - R * 0.3, cy - R * 0.35, R * 0.1, cx, cy, R * 1.02);
      body.addColorStop(0, "rgba(20, 40, 54, 0.62)");
      body.addColorStop(0.62, "rgba(9, 18, 28, 0.55)");
      body.addColorStop(1, "rgba(8, 9, 12, 0.18)");
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, TAU);
      ctx.fillStyle = body;
      ctx.fill();

      const project = (v: Vec3) => {
        const persp = 1 / (1.55 - v.z * 0.22);
        return {
          x: cx + v.x * R * persp,
          y: cy + v.y * R * persp,
          z: v.z,
          s: persp,
        };
      };

      // ── wireframe: latitudes ──────────────────────────────────────────
      const drawArc = (points: Vec3[], width: number, alpha: number, color: string) => {
        ctx.beginPath();
        let started = false;
        for (const p of points) {
          const v = rotate(p, yaw, pitch);
          const q = project(v);
          if (!started) {
            ctx.moveTo(q.x, q.y);
            started = true;
          } else {
            ctx.lineTo(q.x, q.y);
          }
        }
        ctx.strokeStyle = color;
        ctx.globalAlpha = alpha;
        ctx.lineWidth = width;
        ctx.stroke();
        ctx.globalAlpha = 1;
      };

      for (let lat = -60; lat <= 60; lat += 30) {
        const pts: Vec3[] = [];
        for (let i = 0; i <= 120; i++) pts.push(geo(lat, (i / 120) * 360));
        drawArc(pts, 0.75, 0.22, "#22d3ee");
      }
      for (let lon = 0; lon < 360; lon += 30) {
        const pts: Vec3[] = [];
        for (let i = 0; i <= 90; i++) pts.push(geo(-90 + (i / 90) * 180, lon));
        drawArc(pts, 0.75, 0.15, "#38bdf8");
      }

      // ── orbit rings (tilted great circles) ────────────────────────────
      const ringConfigs = [
        { tilt: 1.15, alpha: 0.34, color: "#a78bfa" },
        { tilt: -0.85, alpha: 0.26, color: "#fbbf24" },
      ];
      for (const cfg of ringConfigs) {
        const pts: Vec3[] = [];
        for (let i = 0; i <= 160; i++) {
          const a = (i / 160) * TAU;
          const base = { x: Math.cos(a), y: 0, z: Math.sin(a) };
          // tilt around X before world rotation
          const y = base.y * Math.cos(cfg.tilt) - base.z * Math.sin(cfg.tilt);
          const z = base.y * Math.sin(cfg.tilt) + base.z * Math.cos(cfg.tilt);
          pts.push(rotate({ x: base.x * 1.16, y: y * 1.16, z: z * 1.16 }, yaw * 0.55, pitch));
        }
        ctx.beginPath();
        pts.forEach((p, i) => {
          const q = project(p);
          if (i === 0) ctx.moveTo(q.x, q.y);
          else ctx.lineTo(q.x, q.y);
        });
        ctx.strokeStyle = cfg.color;
        ctx.globalAlpha = cfg.alpha;
        ctx.lineWidth = 1;
        ctx.setLineDash([2, 5]);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
      }

      // ── nodes, painter's algorithm ────────────────────────────────────
      const projected = NODES.map((n, i) => {
        const v = rotate(n, yaw, pitch);
        return { ...project(v), i };
      }).sort((a, b) => a.z - b.z);

      for (const n of projected) {
        const depth = (n.z + 1) / 2;
        const r = (0.7 + depth * 1.9) * n.s;
        const hot = n.i % 37 === 0;
        ctx.beginPath();
        ctx.arc(n.x, n.y, hot ? r * 1.55 : r, 0, TAU);
        if (hot) {
          ctx.fillStyle = `rgba(251, 191, 36, ${0.15 + depth * 0.7})`;
        } else {
          ctx.fillStyle = `rgba(125, 211, 252, ${0.12 + depth * 0.55})`;
        }
        ctx.fill();
      }

      // ── correlation sweep — the analysis pass crossing the sphere ─────
      if (!reduce) {
        const sweep = ((t / 1000) * 0.55) % TAU;
        const sweepPts: Vec3[] = [];
        for (let i = 0; i <= 90; i++) sweepPts.push(geo(-90 + (i / 90) * 180, (sweep * 180) / Math.PI));
        drawArc(sweepPts, 1.4, 0.4, "#22d3ee");
      }

      // ── labelled anchors on the front hemisphere ──────────────────────
      ctx.save();
      ctx.font =
        "600 10.5px 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.textBaseline = "middle";
      for (const a of ANCHORS) {
        const v = rotate(geo(a.lat, a.lon), yaw, pitch);
        if (v.z < 0.05) continue;
        const q = project(v);
        const color = TONE[a.tone];
        const depth = Math.min(1, 0.35 + v.z);

        // tether from the surface node outward
        const lx = q.x + 18;
        const ly = q.y - 16;
        ctx.beginPath();
        ctx.moveTo(q.x, q.y);
        ctx.lineTo(lx, ly);
        ctx.strokeStyle = color;
        ctx.globalAlpha = 0.55 * depth;
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(q.x, q.y, 3.1 * q.s, 0, TAU);
        ctx.fillStyle = color;
        ctx.globalAlpha = depth;
        ctx.fill();

        const tw = ctx.measureText(a.text).width;
        const boxW = tw + 16;
        const boxH = 20;
        let bx = lx + 2;
        let by = ly - boxH / 2;
        if (bx + boxW > w - 8) bx = q.x - boxW - 16;
        bx = Math.max(6, Math.min(w - boxW - 6, bx));
        by = Math.max(6, Math.min(h - boxH - 6, by));

        ctx.globalAlpha = 0.9 * depth;
        ctx.beginPath();
        const rr = 5;
        ctx.moveTo(bx + rr, by);
        ctx.arcTo(bx + boxW, by, bx + boxW, by + boxH, rr);
        ctx.arcTo(bx + boxW, by + boxH, bx, by + boxH, rr);
        ctx.arcTo(bx, by + boxH, bx, by, rr);
        ctx.arcTo(bx, by, bx + boxW, by, rr);
        ctx.closePath();
        ctx.fillStyle = "rgba(8, 9, 12, 0.82)";
        ctx.fill();
        ctx.strokeStyle = color;
        ctx.globalAlpha = 0.4 * depth;
        ctx.stroke();

        ctx.globalAlpha = depth;
        ctx.fillStyle = color;
        ctx.fillText(a.text, bx + 8, by + boxH / 2 + 0.5);
        ctx.globalAlpha = 1;
      }
      ctx.restore();

      // ── horizon rim light ─────────────────────────────────────────────
      const rim = ctx.createRadialGradient(cx, cy, R * 0.92, cx, cy, R * 1.14);
      rim.addColorStop(0, "rgba(34, 211, 238, 0)");
      rim.addColorStop(0.7, "rgba(34, 211, 238, 0.10)");
      rim.addColorStop(1, "rgba(34, 211, 238, 0)");
      ctx.fillStyle = rim;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 1.2, 0, TAU);
      ctx.fill();

      raf = requestAnimationFrame(draw);
    };

    raf = requestAnimationFrame(draw);

    // ── pointer interaction ──────────────────────────────────────────────
    const onDown = (e: PointerEvent) => {
      if (!interactive) return;
      dragging = true;
      px = e.clientX;
      py = e.clientY;
      velYaw = 0;
      velPitch = 0;
      canvas.setPointerCapture(e.pointerId);
      canvas.style.cursor = "grabbing";
    };
    const onMove = (e: PointerEvent) => {
      if (!interactive || !dragging) return;
      const dx = e.clientX - px;
      const dy = e.clientY - py;
      px = e.clientX;
      py = e.clientY;
      yaw += dx * 0.006;
      pitch = Math.max(-1.05, Math.min(1.05, pitch + dy * 0.005));
      velYaw = dx * 0.0012;
      velPitch = dy * 0.001;
    };
    const onUp = () => {
      dragging = false;
      canvas.style.cursor = interactive ? "grab" : "default";
    };

    if (interactive) {
      canvas.style.cursor = "grab";
      canvas.style.touchAction = "none";
      canvas.addEventListener("pointerdown", onDown);
      canvas.addEventListener("pointermove", onMove);
      canvas.addEventListener("pointerup", onUp);
      canvas.addEventListener("pointercancel", onUp);
    }

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      canvas.removeEventListener("pointerdown", onDown);
      canvas.removeEventListener("pointermove", onMove);
      canvas.removeEventListener("pointerup", onUp);
      canvas.removeEventListener("pointercancel", onUp);
    };
  }, [interactive]);

  return (
    <canvas
      ref={ref}
      className={`block h-full w-full ${className}`}
      role="img"
      aria-label="Interactive 3D evidence sphere showing correlated ATT&CK techniques and indicators"
    />
  );
}

/* ══════════════════════════════════════════════════════════════════════════
   Tilt3D — a card that answers the pointer in 3D. Depth is informational
   here: the layer closest to the cursor is the layer that matters.
   ══════════════════════════════════════════════════════════════════════════ */
export function Tilt3D({
  children,
  className = "",
  max = 7,
}: {
  children: React.ReactNode;
  className?: string;
  max?: number;
}) {
  const wrap = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    let raf = 0;
    let tx = 0;
    let ty = 0;
    let gx = 50;
    let gy = 50;

    const apply = () => {
      el.style.transform = `perspective(900px) rotateX(${ty}deg) rotateY(${tx}deg)`;
      el.style.setProperty("--glow-x", `${gx}%`);
      el.style.setProperty("--glow-y", `${gy}%`);
      raf = 0;
    };

    const onMove = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      const nx = (e.clientX - r.left) / r.width;
      const ny = (e.clientY - r.top) / r.height;
      tx = (nx - 0.5) * max * 2;
      ty = -(ny - 0.5) * max * 2;
      gx = nx * 100;
      gy = ny * 100;
      if (!raf) raf = requestAnimationFrame(apply);
    };
    const onLeave = () => {
      tx = 0;
      ty = 0;
      el.style.transform = "perspective(900px) rotateX(0deg) rotateY(0deg)";
    };

    el.addEventListener("pointermove", onMove);
    el.addEventListener("pointerleave", onLeave);
    return () => {
      cancelAnimationFrame(raf);
      el.removeEventListener("pointermove", onMove);
      el.removeEventListener("pointerleave", onLeave);
    };
  }, [max]);

  return (
    <div
      ref={wrap}
      className={`tilt-3d ${className}`}
      style={{ transformStyle: "preserve-3d", transition: "transform 220ms cubic-bezier(0.2,0.7,0.2,1)" }}
    >
      {children}
    </div>
  );
}
