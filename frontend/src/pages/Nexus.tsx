import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import {
  btnGhost,
  btnPrimary,
  ErrorText,
  PageHeader,
  pageCls,
  RiskMeter,
  SeverityBadge,
  Spinner,
  StatCard,
  VerdictBadge,
} from "../components";

/* ══════════════════════════════════════════════════════════════════════════
   Nexus — the platform's unified evidence graph.

   Every node is a persisted row and every edge is a stored relationship. The
   view is deliberately bounded so a single large PCAP cannot turn the graph
   into a hairball; omitted indicators are reported, never hidden.
   ══════════════════════════════════════════════════════════════════════════ */

const WORLD_W = 1200;
const WORLD_H = 780;

const NODE_TYPES = [
  "case",
  "sample",
  "analysis",
  "detection",
  "technique",
  "yara",
  "sandbox",
  "ioc",
] as const;

type NodeType = (typeof NODE_TYPES)[number];

type GraphNode = {
  id: string;
  type: NodeType;
  label: string;
  sublabel?: string;
  risk?: number;
  risk_level?: string;
  href?: string;
  degree?: number;
  meta: Record<string, unknown>;
};

type GraphEdge = {
  id: string;
  source: string;
  target: string;
  relation: string;
  provenance: string;
  weak: boolean;
  weight: number;
};

type Insight = {
  kind: string;
  title: string;
  detail: string;
  node_id: string | null;
};

type GraphResponse = {
  generated_at: string;
  source: string;
  policy: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: {
    nodes: number;
    edges: number;
    samples: number;
    analyses: number;
    detections: number;
    techniques: number;
    indicators: number;
    yara_rules: number;
    sandbox_runs: number;
    cases: number;
    shared_indicators: number;
    shared_indicators_total: number;
    behaviour_events: number;
    analyses_with_telemetry: number;
    indicators_total: number;
  };
  insights: Insight[];
  default_focus: string | null;
  truncated: Array<{
    analysis_id: string;
    sample_ref: string;
    shown: number;
    total: number;
    note: string;
  }>;
};

type TypeMeta = {
  label: string;
  color: string;
  chip: string;
  radius: number;
};

const TYPE_META: Record<NodeType, TypeMeta> = {
  case: {
    label: "Case",
    color: "#22c55e",
    chip: "border-emerald-500/30 bg-green-muted text-green",
    radius: 10,
  },
  sample: {
    label: "Sample",
    color: "#3b82f6",
    chip: "border-blue-500/30 bg-blue-muted text-blue",
    radius: 11,
  },
  analysis: {
    label: "Analysis",
    color: "#22d3ee",
    chip: "border-accent/30 bg-accent-muted text-accent",
    radius: 8.5,
  },
  detection: {
    label: "Detection",
    color: "#ef4444",
    chip: "border-red-500/30 bg-red-muted text-red",
    radius: 7.5,
  },
  technique: {
    label: "ATT&CK",
    color: "#a78bfa",
    chip: "border-purple-500/30 bg-purple/10 text-purple",
    radius: 7,
  },
  yara: {
    label: "YARA rule",
    color: "#f59e0b",
    chip: "border-amber-500/30 bg-amber-muted text-amber",
    radius: 6.5,
  },
  sandbox: {
    label: "Sandbox run",
    color: "#94a3b8",
    chip: "border-slate-500/30 bg-slate-500/10 text-slate-300",
    radius: 6.5,
  },
  ioc: {
    label: "Indicator",
    color: "#7dd3fc",
    chip: "border-sky-500/30 bg-sky-500/10 text-sky-300",
    radius: 4.5,
  },
};

const INSIGHT_LABEL: Record<string, string> = {
  shared_indicator: "Cross-sample IOC",
  priority_indicator: "High-confidence IOC",
  shared_technique: "Shared technique",
  shared_rule: "Shared rule",
  summary: "Coverage note",
};

const ALL_TYPES_ENABLED = Object.fromEntries(
  NODE_TYPES.map((type) => [type, true]),
) as Record<NodeType, boolean>;

/* ── Small utilities ─────────────────────────────────────────────────────── */

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function hashString(value: string): number {
  let hash = 2166136261;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0) / 4294967295;
}

function shorten(value: string, max = 36): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

function text(value: unknown, fallback = "—"): string {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "string") return value;
  if (typeof value === "number") {
    return Number.isInteger(value) ? value.toLocaleString() : value.toFixed(2);
  }
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return fallback;
}

function percent(value: unknown): string {
  const number = Number(value);
  return Number.isFinite(number) ? `${Math.round(number * 100)}%` : "—";
}

function scoreText(value: unknown): string {
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(2) : "unscored";
}

function formatDate(value: unknown): string {
  if (typeof value !== "string" || !value) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function formatBytes(value: unknown): string {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return "—";
  const units = ["B", "KB", "MB", "GB"];
  let size = number;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(index === 0 || size >= 10 ? 0 : 1)} ${units[index]}`;
}

function formatDuration(value: unknown): string {
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) return "—";
  return number < 1000
    ? `${Math.round(number)} ms`
    : `${(number / 1000).toFixed(1)} s`;
}

/* ── Force layout (deterministic, no dependency) ─────────────────────────── */

type Point = { x: number; y: number };
type SimPoint = Point & { vx: number; vy: number };

const RING: Record<NodeType, number> = {
  case: 115,
  sample: 170,
  analysis: 255,
  sandbox: 345,
  detection: 370,
  technique: 395,
  yara: 425,
  ioc: 505,
};

const ANGLE_OFFSET: Record<NodeType, number> = {
  case: -Math.PI / 2,
  sample: Math.PI / 2,
  analysis: 0,
  sandbox: Math.PI,
  detection: Math.PI / 4,
  technique: Math.PI / 3,
  yara: (Math.PI * 2) / 3,
  ioc: 0,
};

function radiusOf(node: GraphNode): number {
  return TYPE_META[node.type].radius + Math.min(3.5, (node.degree ?? 0) * 0.16);
}

function springLength(edge: GraphEdge): number {
  if (edge.weak) return 145;
  if (edge.relation === "case evidence") return 95;
  if (edge.relation === "analysed as") return 82;
  if (edge.relation === "extracted indicator") return 112;
  if (edge.relation === "maps to") return 66;
  if (edge.relation === "detonated as") return 92;
  return 96;
}

function computeLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  seed: number,
): Map<string, Point> {
  const groups = new Map<NodeType, GraphNode[]>();
  for (const node of nodes) {
    const group = groups.get(node.type) ?? [];
    group.push(node);
    groups.set(node.type, group);
  }

  const points = new Map<string, SimPoint>();
  for (const [type, group] of groups) {
    const ordered = [...group].sort((a, b) => a.id.localeCompare(b.id));
    ordered.forEach((node, index) => {
      const fraction = ordered.length === 1 ? 0 : index / ordered.length;
      const angle =
        ANGLE_OFFSET[type] +
        fraction * Math.PI * 2 +
        (hashString(`${node.id}:${seed}`) - 0.5) * 0.5;
      const ring =
        RING[type] + (hashString(`${node.id}:ring:${seed}`) - 0.5) * 46;
      points.set(node.id, {
        x: WORLD_W / 2 + Math.cos(angle) * ring,
        y: WORLD_H / 2 + Math.sin(angle) * ring * 0.78,
        vx: 0,
        vy: 0,
      });
    });
  }

  const activeEdges = edges.filter(
    (edge) => points.has(edge.source) && points.has(edge.target),
  );
  // Keep the simulation within a predictable budget. Repulsion is O(n²), so a
  // dense corpus trades iterations for a layout that still settles quickly on
  // an exhibition laptop instead of freezing the tab.
  const pairCount = Math.max(1, (nodes.length * (nodes.length - 1)) / 2);
  const iterations = clamp(Math.round(9_000_000 / pairCount), 90, 460);

  for (let iteration = 0; iteration < iterations; iteration += 1) {
    // Pairwise repulsion plus a collision floor.
    for (let i = 0; i < nodes.length; i += 1) {
      const a = nodes[i];
      const pa = points.get(a.id);
      if (!pa) continue;
      for (let j = i + 1; j < nodes.length; j += 1) {
        const b = nodes[j];
        const pb = points.get(b.id);
        if (!pb) continue;
        let dx = pb.x - pa.x;
        let dy = pb.y - pa.y;
        let distanceSquared = dx * dx + dy * dy;
        if (distanceSquared < 0.01) {
          dx = hashString(`${a.id}:${b.id}`) - 0.5;
          dy = hashString(`${b.id}:${a.id}`) - 0.5;
          distanceSquared = Math.max(0.01, dx * dx + dy * dy);
        }
        const distance = Math.sqrt(distanceSquared);
        const minDistance = radiusOf(a) + radiusOf(b) + 12;
        const repulsion =
          2400 / (distanceSquared + 120) +
          (distance < minDistance ? (minDistance - distance) * 0.16 : 0);
        const fx = (dx / distance) * repulsion;
        const fy = (dy / distance) * repulsion;
        pa.vx -= fx;
        pa.vy -= fy;
        pb.vx += fx;
        pb.vy += fy;
      }
    }

    // Springs along persisted relationships.
    for (const edge of activeEdges) {
      const source = points.get(edge.source);
      const target = points.get(edge.target);
      if (!source || !target) continue;
      const dx = target.x - source.x;
      const dy = target.y - source.y;
      const distance = Math.max(0.01, Math.sqrt(dx * dx + dy * dy));
      const desired = springLength(edge);
      const force = (distance - desired) * 0.014;
      const fx = (dx / distance) * force;
      const fy = (dy / distance) * force;
      source.vx += fx;
      source.vy += fy;
      target.vx -= fx;
      target.vy -= fy;
    }

    for (const node of nodes) {
      const point = points.get(node.id);
      if (!point) continue;
      point.vx += (WORLD_W / 2 - point.x) * 0.0014;
      point.vy += (WORLD_H / 2 - point.y) * 0.0014;
      point.vx *= 0.84;
      point.vy *= 0.84;
      const speed = Math.hypot(point.vx, point.vy);
      if (speed > 9) {
        point.vx = (point.vx / speed) * 9;
        point.vy = (point.vy / speed) * 9;
      }
      point.x = clamp(point.x + point.vx, 70, WORLD_W - 70);
      point.y = clamp(point.y + point.vy, 58, WORLD_H - 58);
    }
  }

  const result = new Map<string, Point>();
  for (const [id, point] of points) {
    result.set(id, { x: point.x, y: point.y });
  }
  return result;
}

/* ── Inspector facts ─────────────────────────────────────────────────────── */

type Fact = { label: string; value: string; mono?: boolean; full?: boolean };

function factsFor(node: GraphNode): Fact[] {
  const meta = node.meta;
  const facts: Fact[] = [];
  const add = (label: string, value: unknown, options?: { mono?: boolean; full?: boolean }) => {
    facts.push({ label, value: text(value), ...options });
  };

  if (node.type === "sample") {
    add("Verdict", meta.verdict);
    add("Analyses", meta.analysis_count);
    add("Size", formatBytes(meta.size));
    add("MIME type", meta.mime_type);
    add("SHA-256", meta.sha256, { mono: true, full: true });
    add("Submitted", formatDate(meta.created_at));
  } else if (node.type === "analysis") {
    add("Verdict", meta.verdict);
    add("Behaviour events", Number(meta.behaviour_events ?? 0).toLocaleString());
    add(
      "Indicators shown",
      `${text(meta.indicator_count, "0")} of ${text(meta.indicator_total, "0")}`,
    );
    add("Detections", meta.detection_count);
    add("Techniques", meta.technique_count);
    add("Completed", formatDate(meta.completed_at));
    add("Sample", meta.sample_ref, { mono: true });
  } else if (node.type === "detection") {
    add("Severity", meta.severity);
    add("Confidence", percent(meta.confidence));
    add("Technique", meta.technique_id, { mono: true });
    add("Tactic", meta.tactic);
    add("Occurrences", meta.count);
    add("Analysis", meta.analysis_id, { mono: true });
  } else if (node.type === "technique") {
    add("Technique", meta.technique_id, { mono: true });
    add("Tactic", meta.tactic);
    add("Observed in", `${text(meta.analysis_count, "0")} analyses`);
    add("Detections", meta.detection_count);
  } else if (node.type === "yara") {
    add("Family", meta.family);
    add("Severity", meta.severity);
    add("Matches", meta.match_count);
    add("Analyses", meta.analysis_count);
  } else if (node.type === "sandbox") {
    add("Status", meta.status);
    add("Backend", meta.backend);
    add("Duration", formatDuration(meta.duration_ms));
    add("Processes", meta.process_count);
    add("File events", meta.file_event_count);
    add("Network events", meta.network_event_count);
    add("VM", meta.vm_name, { mono: true });
    if (meta.error) add("Error", meta.error);
  } else if (node.type === "ioc") {
    add("Indicator type", meta.type);
    add(
      "Best score",
      meta.score === null ? "Unscored telemetry" : scoreText(meta.score),
    );
    add("Source", meta.source);
    add("Analyses", meta.analysis_count);
    add("Samples", meta.sample_count);
    add("First seen", formatDate(meta.first_seen));
    add("Value", meta.value, { mono: true, full: true });
  } else if (node.type === "case") {
    add("Status", meta.status);
    add("Severity", meta.severity);
    add("Assigned to", meta.assigned_to);
    add("Samples", meta.sample_count);
    add("Opened", formatDate(meta.created_at));
  }

  return facts;
}

/* ── Icons ───────────────────────────────────────────────────────────────── */

function Glyph({
  path,
  className = "h-4 w-4",
}: {
  path: string;
  className?: string;
}) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden
    >
      <path d={path} />
    </svg>
  );
}

const GLYPHS = {
  plus: "M12 5v14M5 12h14",
  minus: "M5 12h14",
  fit: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  reset: "M3 12a9 9 0 1 0 3-6.7M3 4v5h5",
  download: "M12 3v12M7 10l5 5 5-5M5 21h14",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM21 21l-4.35-4.35",
  close: "M6 6l12 12M18 6L6 18",
  arrow: "M5 12h14M13 6l6 6-6 6",
};

/* ── Page ────────────────────────────────────────────────────────────────── */

export default function Nexus() {
  const [data, setData] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [enabled, setEnabled] = useState<Record<NodeType, boolean>>(
    ALL_TYPES_ENABLED,
  );
  const [showWeak, setShowWeak] = useState(true);
  const [neighborhoodOnly, setNeighborhoodOnly] = useState(false);
  const [layoutSeed, setLayoutSeed] = useState(0);
  const [search, setSearch] = useState("");
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [dragging, setDragging] = useState(false);
  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<{
    x: number;
    y: number;
    viewX: number;
    viewY: number;
  } | null>(null);

  const load = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true);
    else setLoading(true);
    try {
      const body = await api.get<GraphResponse>("/nexus/graph");
      setData(body);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load the evidence graph");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const nodes = data?.nodes ?? [];
  const edges = data?.edges ?? [];

  const nodeById = useMemo(
    () => new Map(nodes.map((node) => [node.id, node])),
    [nodes],
  );

  const adjacency = useMemo(() => {
    const graph = new Map<string, GraphEdge[]>();
    for (const edge of edges) {
      const source = graph.get(edge.source) ?? [];
      source.push(edge);
      graph.set(edge.source, source);
      const target = graph.get(edge.target) ?? [];
      target.push(edge);
      graph.set(edge.target, target);
    }
    return graph;
  }, [edges]);

  const layout = useMemo(
    () => computeLayout(nodes, edges, layoutSeed),
    [nodes, edges, layoutSeed],
  );

  useEffect(() => {
    if (!data) return;
    setSelectedId((current) =>
      current && data.nodes.some((node) => node.id === current)
        ? current
        : data.default_focus,
    );
  }, [data]);

  useEffect(() => {
    const element = svgRef.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const matrix = element.getScreenCTM();
      if (!matrix) return;
      const point = new DOMPoint(event.clientX, event.clientY).matrixTransform(
        matrix.inverse(),
      );
      setView((previous) => {
        const factor = event.deltaY < 0 ? 1.1 : 0.9;
        const nextK = clamp(previous.k * factor, 0.35, 3.2);
        const worldX = (point.x - previous.x) / previous.k;
        const worldY = (point.y - previous.y) / previous.k;
        return { k: nextK, x: point.x - worldX * nextK, y: point.y - worldY * nextK };
      });
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, []);

  const baseVisibleIds = useMemo(() => {
    const visible = new Set<string>();
    for (const node of nodes) {
      if (!enabled[node.type]) continue;
      if (!showWeak && node.type === "ioc") {
        const strong = (adjacency.get(node.id) ?? []).some((edge) => !edge.weak);
        if (!strong) continue;
      }
      visible.add(node.id);
    }
    return visible;
  }, [nodes, enabled, showWeak, adjacency]);

  const visibleIds = useMemo(() => {
    if (!neighborhoodOnly || !selectedId || !baseVisibleIds.has(selectedId)) {
      return baseVisibleIds;
    }
    const visible = new Set<string>([selectedId]);
    let frontier = [selectedId];
    for (let depth = 0; depth < 2; depth += 1) {
      const next: string[] = [];
      for (const id of frontier) {
        for (const edge of adjacency.get(id) ?? []) {
          if (!showWeak && edge.weak) continue;
          const other = edge.source === id ? edge.target : edge.source;
          if (!baseVisibleIds.has(other) || visible.has(other)) continue;
          visible.add(other);
          next.push(other);
        }
      }
      frontier = next;
    }
    return visible;
  }, [baseVisibleIds, neighborhoodOnly, selectedId, adjacency, showWeak]);

  const visibleNodes = useMemo(
    () => nodes.filter((node) => visibleIds.has(node.id)),
    [nodes, visibleIds],
  );

  const visibleEdges = useMemo(
    () =>
      edges.filter(
        (edge) =>
          visibleIds.has(edge.source) &&
          visibleIds.has(edge.target) &&
          (showWeak || !edge.weak),
      ),
    [edges, visibleIds, showWeak],
  );

  const selected = selectedId ? nodeById.get(selectedId) ?? null : null;
  const activeId = hoverId ?? selectedId;
  const activeNeighbors = useMemo(() => {
    if (!activeId) return null;
    const set = new Set<string>([activeId]);
    for (const edge of adjacency.get(activeId) ?? []) {
      set.add(edge.source);
      set.add(edge.target);
    }
    return set;
  }, [activeId, adjacency]);

  const neighbors = useMemo(() => {
    if (!selectedId) return [];
    return (adjacency.get(selectedId) ?? [])
      .map((edge) => {
        const otherId = edge.source === selectedId ? edge.target : edge.source;
        const node = nodeById.get(otherId);
        return node ? { node, edge } : null;
      })
      .filter(
        (
          item,
        ): item is {
          node: GraphNode;
          edge: GraphEdge;
        } => item !== null,
      );
  }, [selectedId, adjacency, nodeById]);

  const neighborGroups = useMemo(() => {
    const groups = new Map<string, Array<{ node: GraphNode; edge: GraphEdge }>>();
    for (const item of neighbors) {
      const group = groups.get(item.edge.relation) ?? [];
      group.push(item);
      groups.set(item.edge.relation, group);
    }
    return [...groups.entries()]
      .map(([relation, items]) => ({
        relation,
        items: [...items].sort(
          (a, b) =>
            Number(a.edge.weak) - Number(b.edge.weak) ||
            a.node.type.localeCompare(b.node.type) ||
            a.node.label.localeCompare(b.node.label),
        ),
      }))
      .sort((a, b) => a.relation.localeCompare(b.relation));
  }, [neighbors]);

  const searchResults = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (needle.length < 2) return [];
    return nodes
      .filter((node) =>
        `${node.label} ${node.sublabel ?? ""} ${node.id}`
          .toLowerCase()
          .includes(needle),
      )
      .slice(0, 8);
  }, [nodes, search]);

  const selectNode = useCallback(
    (id: string, center = false) => {
      setSelectedId(id);
      if (!center) return;
      const point = layout.get(id);
      if (!point) return;
      setView((previous) => ({
        ...previous,
        x: WORLD_W / 2 - point.x * previous.k,
        y: WORLD_H / 2 - point.y * previous.k,
      }));
    },
    [layout],
  );

  const fitView = useCallback(() => {
    if (visibleNodes.length === 0) return;
    const points = visibleNodes
      .map((node) => layout.get(node.id))
      .filter((point): point is Point => point !== undefined);
    if (points.length === 0) return;
    const xs = points.map((point) => point.x);
    const ys = points.map((point) => point.y);
    const minX = Math.min(...xs);
    const maxX = Math.max(...xs);
    const minY = Math.min(...ys);
    const maxY = Math.max(...ys);
    const width = Math.max(1, maxX - minX);
    const height = Math.max(1, maxY - minY);
    const scale = clamp(
      Math.min((WORLD_W - 160) / width, (WORLD_H - 160) / height),
      0.35,
      1.8,
    );
    setView({
      k: scale,
      x: WORLD_W / 2 - ((minX + maxX) / 2) * scale,
      y: WORLD_H / 2 - ((minY + maxY) / 2) * scale,
    });
  }, [layout, visibleNodes]);

  const zoomBy = (factor: number) => {
    setView((previous) => {
      const nextK = clamp(previous.k * factor, 0.35, 3.2);
      const centerX = WORLD_W / 2;
      const centerY = WORLD_H / 2;
      const worldX = (centerX - previous.x) / previous.k;
      const worldY = (centerY - previous.y) / previous.k;
      return { k: nextK, x: centerX - worldX * nextK, y: centerY - worldY * nextK };
    });
  };

  const resetView = () => setView({ x: 0, y: 0, k: 1 });

  const resetFilters = () => {
    setEnabled(ALL_TYPES_ENABLED);
    setShowWeak(true);
    setNeighborhoodOnly(false);
    setSearch("");
  };

  const toggleType = (type: NodeType) => {
    if (enabled[type] && selected?.type === type) setSelectedId(null);
    setEnabled((previous) => ({ ...previous, [type]: !previous[type] }));
  };

  const exportJson = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `nexus-graph-${new Date()
      .toISOString()
      .slice(0, 19)
      .replace(/[:T]/g, "-")}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const onPointerDown = (event: ReactPointerEvent<SVGSVGElement>) => {
    if (event.button !== 0) return;
    dragRef.current = {
      x: event.clientX,
      y: event.clientY,
      viewX: view.x,
      viewY: view.y,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
  };

  const onPointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const matrix = event.currentTarget.getScreenCTM();
    const scaleX = matrix && matrix.a ? 1 / matrix.a : 1;
    const scaleY = matrix && matrix.d ? 1 / matrix.d : 1;
    setView({
      ...view,
      x: drag.viewX + (event.clientX - drag.x) * scaleX,
      y: drag.viewY + (event.clientY - drag.y) * scaleY,
    });
  };

  const endDrag = (event: ReactPointerEvent<SVGSVGElement>) => {
    dragRef.current = null;
    setDragging(false);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  };

  const counts = useMemo(() => {
    const result = Object.fromEntries(NODE_TYPES.map((type) => [type, 0])) as Record<
      NodeType,
      number
    >;
    for (const node of nodes) result[node.type] += 1;
    return result;
  }, [nodes]);

  if (loading && !data) {
    return (
      <div className={pageCls}>
        <PageHeader
          kicker="THREAT KNOWLEDGE GRAPH"
          title="Nexus"
          desc="Mapping every persisted sample, analysis and finding into one connected investigation surface."
        />
        <Spinner label="Reading persisted evidence and resolving relationships…" />
      </div>
    );
  }

  if (!data) {
    return (
      <div className={pageCls}>
        <PageHeader kicker="THREAT KNOWLEDGE GRAPH" title="Nexus" />
        <ErrorText message={`${error || "The graph could not be loaded."} — retry when the backend is available.`} />
        <button type="button" className={btnPrimary} onClick={() => void load()}>
          Retry
        </button>
      </div>
    );
  }

  const policy = data.policy;
  const generated = formatDate(data.generated_at);
  const hasSelection = Boolean(selected);
  const selectedFacts = selected ? factsFor(selected) : [];
  const selectedEvidence = Array.isArray(selected?.meta.evidence)
    ? (selected?.meta.evidence as unknown[]).map(String).slice(0, 3)
    : [];
  const linkLabel =
    selected?.type === "case"
      ? "Open case file"
      : selected?.type === "yara"
        ? "Open rule manager"
        : selected?.type === "sandbox"
          ? "Open live sandbox"
          : "Open sample record";

  return (
    <div className={pageCls}>
      <PageHeader
        kicker="THREAT KNOWLEDGE GRAPH"
        title="Nexus"
        desc="Follow a verdict backwards through the sample, analysis, detection, ATT&CK technique, indicator, YARA match, sandbox run and case that produced it — one connected graph, no invented edges."
        actions={
          <>
            <button
              type="button"
              className={btnGhost}
              onClick={() => void load(true)}
              disabled={refreshing}
            >
              {refreshing ? "Refreshing…" : "Refresh"}
            </button>
            <button type="button" className={btnGhost} onClick={exportJson}>
              <Glyph path={GLYPHS.download} className="h-3.5 w-3.5" />
              Export graph
            </button>
            <Link to="/malwaremind-lab" className={btnPrimary}>
              Evidence lab
              <Glyph path={GLYPHS.arrow} className="h-3.5 w-3.5" />
            </Link>
          </>
        }
      />

      {error && <ErrorText message={`${error} — showing the last loaded graph.`} />}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <StatCard
          label="Evidence objects"
          value={data.stats.nodes.toLocaleString()}
          accent="via-accent/60 to-accent/10"
        />
        <StatCard
          label="Relationships"
          value={data.stats.edges.toLocaleString()}
          accent="via-blue/60 to-blue/10"
        />
        <StatCard
          label="Cross-sample IOCs"
          value={data.stats.shared_indicators.toLocaleString()}
          tone={data.stats.shared_indicators > 0 ? "text-red" : undefined}
          accent="via-red/60 to-red/10"
        />
        <StatCard
          label="Completed analyses"
          value={data.stats.analyses.toLocaleString()}
          accent="via-purple/60 to-purple/10"
        />
        <StatCard
          label="Telemetry events"
          value={data.stats.behaviour_events.toLocaleString()}
          accent="via-amber/60 to-amber/10"
        />
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[264px_minmax(0,1fr)_342px]">
        {/* ── Filters and insights ──────────────────────────────────── */}
        <aside className="order-2 space-y-4 xl:order-1">
          <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
            <div className="relative">
              <Glyph
                path={GLYPHS.search}
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-3"
              />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Escape") setSearch("");
                }}
                placeholder="Search evidence…"
                aria-label="Search the evidence graph"
                className="w-full rounded-lg border border-edge-2 bg-surface-1/70 py-2 pl-8 pr-3 text-[12px] text-ink-0 placeholder:text-ink-3 transition focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
              />
              {searchResults.length > 0 && (
                <div className="absolute inset-x-0 top-full z-30 mt-1 max-h-72 overflow-y-auto rounded-lg border border-edge-2 bg-surface-2 shadow-2xl">
                  {searchResults.map((node) => (
                    <button
                      key={node.id}
                      type="button"
                      onClick={() => {
                        setEnabled((previous) => ({
                          ...previous,
                          [node.type]: true,
                        }));
                        selectNode(node.id, true);
                        setSearch("");
                      }}
                      className="flex w-full items-center gap-2 border-b border-edge-1 px-2.5 py-2 text-left last:border-0 hover:bg-surface-3"
                    >
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ background: TYPE_META[node.type].color }}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[11px] font-semibold text-ink-0">
                          {node.label}
                        </span>
                        <span className="block truncate text-[9.5px] text-ink-3">
                          {TYPE_META[node.type].label}
                          {node.sublabel ? ` · ${node.sublabel}` : ""}
                        </span>
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-3 flex items-center justify-between">
              <span className="text-[9.5px] font-bold uppercase tracking-[0.2em] text-ink-3">
                Layers
              </span>
              <button
                type="button"
                onClick={() => setEnabled(ALL_TYPES_ENABLED)}
                className="text-[10px] font-semibold text-accent hover:underline"
              >
                All
              </button>
            </div>
            <div className="mt-1">
              {NODE_TYPES.map((type) => (
                <button
                  key={type}
                  type="button"
                  onClick={() => toggleType(type)}
                  className={`flex w-full items-center gap-2 rounded-md px-1.5 py-1.5 text-left transition hover:bg-surface-3/60 ${
                    enabled[type] ? "" : "opacity-35"
                  }`}
                  aria-pressed={enabled[type]}
                >
                  <span
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ background: TYPE_META[type].color }}
                  />
                  <span className="min-w-0 flex-1 truncate text-[11.5px] text-ink-1">
                    {TYPE_META[type].label}
                  </span>
                  <span className="hash-mono text-[9.5px] text-ink-3">
                    {counts[type].toLocaleString()}
                  </span>
                  <span
                    className={`relative h-3.5 w-6 shrink-0 rounded-full transition ${
                      enabled[type] ? "bg-accent/70" : "bg-surface-4"
                    }`}
                  >
                    <span
                      className={`absolute top-0.5 h-2.5 w-2.5 rounded-full bg-surface-0 transition-all ${
                        enabled[type] ? "left-3" : "left-0.5"
                      }`}
                    />
                  </span>
                </button>
              ))}
            </div>

            <div className="mt-3 space-y-2 border-t border-edge-1 pt-3">
              <button
                type="button"
                onClick={() => setShowWeak((previous) => !previous)}
                className="flex w-full items-center justify-between gap-2 text-left"
                aria-pressed={showWeak}
              >
                <span>
                  <span className="block text-[11px] font-semibold text-ink-1">
                    Unscored telemetry
                  </span>
                  <span className="block text-[9.5px] leading-relaxed text-ink-3">
                    Dashed links; lower confidence
                  </span>
                </span>
                <span
                  className={`relative h-3.5 w-6 shrink-0 rounded-full transition ${
                    showWeak ? "bg-amber/70" : "bg-surface-4"
                  }`}
                >
                  <span
                    className={`absolute top-0.5 h-2.5 w-2.5 rounded-full bg-surface-0 transition-all ${
                      showWeak ? "left-3" : "left-0.5"
                    }`}
                  />
                </span>
              </button>
              <button
                type="button"
                onClick={() => setNeighborhoodOnly((previous) => !previous)}
                className="flex w-full items-center justify-between gap-2 text-left"
                aria-pressed={neighborhoodOnly}
              >
                <span>
                  <span className="block text-[11px] font-semibold text-ink-1">
                    Neighborhood only
                  </span>
                  <span className="block text-[9.5px] leading-relaxed text-ink-3">
                    Two hops from the selected node
                  </span>
                </span>
                <span
                  className={`relative h-3.5 w-6 shrink-0 rounded-full transition ${
                    neighborhoodOnly ? "bg-accent/70" : "bg-surface-4"
                  }`}
                >
                  <span
                    className={`absolute top-0.5 h-2.5 w-2.5 rounded-full bg-surface-0 transition-all ${
                      neighborhoodOnly ? "left-3" : "left-0.5"
                    }`}
                  />
                </span>
              </button>
            </div>
          </div>

          <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-3.5">
            <div className="flex items-center justify-between">
              <span className="text-[9.5px] font-bold uppercase tracking-[0.2em] text-ink-3">
                Correlation insights
              </span>
              <span className="hash-mono text-[9px] text-ink-3">{data.insights.length}</span>
            </div>
            <div className="mt-2 space-y-1.5">
              {data.insights.map((insight, index) => {
                const clickable = Boolean(insight.node_id);
                const content = (
                  <>
                    <span className="block text-[8.5px] font-bold uppercase tracking-[0.14em] text-ink-3">
                      {INSIGHT_LABEL[insight.kind] ?? insight.kind}
                    </span>
                    <span className="mt-0.5 block truncate text-[11.5px] font-semibold text-ink-0">
                      {insight.title}
                    </span>
                    <span className="mt-0.5 block text-[9.5px] leading-relaxed text-ink-3">
                      {insight.detail}
                    </span>
                  </>
                );
                return clickable ? (
                  <button
                    key={`${insight.kind}-${index}`}
                    type="button"
                    onClick={() => {
                      if (!insight.node_id) return;
                      const target = nodeById.get(insight.node_id);
                      if (target) {
                        setEnabled((previous) => ({
                          ...previous,
                          [target.type]: true,
                        }));
                      }
                      selectNode(insight.node_id, true);
                    }}
                    className="w-full rounded-lg border border-edge-1 bg-surface-1/60 px-2.5 py-2 text-left transition hover:border-accent/40 hover:bg-surface-2"
                  >
                    {content}
                  </button>
                ) : (
                  <div
                    key={`${insight.kind}-${index}`}
                    className="rounded-lg border border-edge-1 bg-surface-1/60 px-2.5 py-2"
                  >
                    {content}
                  </div>
                );
              })}
            </div>
          </div>

          <p className="px-1 text-[9.5px] leading-relaxed text-ink-3">
            {policy}
          </p>
        </aside>

        {/* ── Graph canvas ──────────────────────────────────────────── */}
        <section className="order-1 overflow-hidden rounded-xl border border-edge-1 bg-surface-1/60 xl:order-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-edge-1 px-3 py-2">
            <span className="flex items-center gap-1.5 text-[9.5px] font-bold uppercase tracking-[0.18em] text-ink-3">
              <span className="h-1.5 w-1.5 rounded-full bg-accent glow-dot" />
              Live evidence map
            </span>
            <span className="hash-mono text-[9.5px] text-ink-3">
              {visibleNodes.length.toLocaleString()}/{data.stats.nodes.toLocaleString()} objects ·{" "}
              {visibleEdges.length.toLocaleString()}/{data.stats.edges.toLocaleString()} links
            </span>
            <div className="ml-auto flex items-center gap-1">
              <button
                type="button"
                onClick={() => zoomBy(1.18)}
                className="rounded border border-edge-1 px-1.5 py-1 text-ink-2 transition hover:border-edge-2 hover:text-ink-0"
                aria-label="Zoom in"
                title="Zoom in"
              >
                <Glyph path={GLYPHS.plus} className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => zoomBy(1 / 1.18)}
                className="rounded border border-edge-1 px-1.5 py-1 text-ink-2 transition hover:border-edge-2 hover:text-ink-0"
                aria-label="Zoom out"
                title="Zoom out"
              >
                <Glyph path={GLYPHS.minus} className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={fitView}
                className="rounded border border-edge-1 px-1.5 py-1 text-ink-2 transition hover:border-edge-2 hover:text-ink-0"
                aria-label="Fit graph"
                title="Fit graph"
              >
                <Glyph path={GLYPHS.fit} className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={resetView}
                className="rounded border border-edge-1 px-1.5 py-1 text-ink-2 transition hover:border-edge-2 hover:text-ink-0"
                aria-label="Reset view"
                title="Reset view"
              >
                <Glyph path={GLYPHS.reset} className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setLayoutSeed((seed) => seed + 1)}
                className="rounded border border-edge-1 px-2 py-1 text-[10px] font-semibold text-ink-2 transition hover:border-edge-2 hover:text-ink-0"
                title="Recompute the force layout"
              >
                Re-layout
              </button>
            </div>
          </div>

          <div className="relative h-[510px] bg-surface-0 sm:h-[580px] xl:h-[660px]">
            <svg
              ref={svgRef}
              viewBox={`0 0 ${WORLD_W} ${WORLD_H}`}
              className={`h-full w-full touch-none select-none ${
                dragging ? "cursor-grabbing" : "cursor-grab"
              }`}
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={endDrag}
              onPointerCancel={endDrag}
              onDoubleClick={fitView}
              role="img"
              aria-label="Interactive graph of cases, samples, analyses and their evidence"
            >
              <defs>
                <pattern
                  id="nexus-dots"
                  width="30"
                  height="30"
                  patternUnits="userSpaceOnUse"
                >
                  <circle cx="1.2" cy="1.2" r="1.1" fill="#1d2534" />
                </pattern>
                <radialGradient id="nexus-glow" cx="50%" cy="46%" r="62%">
                  <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.08" />
                  <stop offset="55%" stopColor="#3b82f6" stopOpacity="0.025" />
                  <stop offset="100%" stopColor="#08090c" stopOpacity="0" />
                </radialGradient>
                <filter id="nexus-soft-glow" x="-80%" y="-80%" width="260%" height="260%">
                  <feGaussianBlur stdDeviation="4" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>
              <rect width={WORLD_W} height={WORLD_H} fill="#08090c" />
              <rect width={WORLD_W} height={WORLD_H} fill="url(#nexus-dots)" />
              <rect width={WORLD_W} height={WORLD_H} fill="url(#nexus-glow)" />

              <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
                <g>
                  {visibleEdges.map((edge) => {
                    const source = layout.get(edge.source);
                    const target = layout.get(edge.target);
                    if (!source || !target) return null;
                    const active =
                      Boolean(activeId) &&
                      (edge.source === activeId || edge.target === activeId);
                    const dimmed = Boolean(activeId) && !active;
                    const color = TYPE_META[nodeById.get(edge.source)?.type ?? "ioc"].color;
                    return (
                      <line
                        key={edge.id}
                        x1={source.x}
                        y1={source.y}
                        x2={target.x}
                        y2={target.y}
                        stroke={color}
                        strokeOpacity={active ? 0.8 : dimmed ? 0.035 : 0.16}
                        strokeWidth={active ? 1.8 : 0.9}
                        strokeDasharray={edge.weak ? "3 5" : undefined}
                        strokeLinecap="round"
                      />
                    );
                  })}
                </g>

                <g>
                  {visibleNodes.map((node) => {
                    const point = layout.get(node.id);
                    if (!point) return null;
                    const meta = TYPE_META[node.type];
                    const radius = radiusOf(node);
                    const isSelected = node.id === selectedId;
                    const isHovered = node.id === hoverId;
                    const isActive = node.id === activeId;
                    const isNeighbor = activeNeighbors?.has(node.id) ?? false;
                    const dimmed = Boolean(activeNeighbors) && !isNeighbor;
                    const labelVisible =
                      isActive ||
                      isNeighbor ||
                      node.type === "sample" ||
                      node.type === "analysis" ||
                      node.type === "case" ||
                      ((node.degree ?? 0) >= 4 && node.type !== "ioc");
                    // The group is already translated to the node, so the label
                    // offset must stay local. Flip it above nodes near the
                    // bottom edge so the label is not clipped by the viewBox.
                    const labelY =
                      point.y > WORLD_H - 76 ? -(radius + 8) : radius + 12;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${point.x} ${point.y})`}
                        className="cursor-pointer outline-none"
                        onClick={(event) => {
                          event.stopPropagation();
                          selectNode(node.id);
                        }}
                        onPointerDown={(event) => event.stopPropagation()}
                        onPointerEnter={() => setHoverId(node.id)}
                        onPointerLeave={() => setHoverId(null)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            selectNode(node.id);
                          }
                        }}
                        tabIndex={0}
                        role="button"
                        aria-label={`${meta.label}: ${node.label}`}
                      >
                        <title>
                          {node.label}
                          {node.sublabel ? ` · ${node.sublabel}` : ""} · {meta.label}
                        </title>
                        {isSelected && (
                          <circle
                            r={radius + 7}
                            fill="none"
                            stroke={meta.color}
                            strokeOpacity={0.5}
                            strokeWidth={1.1}
                            className="animate-pulse"
                          />
                        )}
                        {isHovered && !isSelected && (
                          <circle
                            r={radius + 4}
                            fill="none"
                            stroke={meta.color}
                            strokeOpacity={0.55}
                            strokeWidth={1}
                          />
                        )}
                        <circle
                          r={radius}
                          fill={meta.color}
                          fillOpacity={dimmed ? 0.16 : 0.92}
                          stroke={isSelected ? "#eef0f4" : "#08090c"}
                          strokeWidth={isSelected ? 2 : 1.4}
                          filter={isActive ? "url(#nexus-soft-glow)" : undefined}
                        />
                        {(node.type === "sample" ||
                          node.type === "analysis" ||
                          node.type === "case" ||
                          node.type === "detection") && (
                          <circle
                            r={Math.max(1.5, radius * 0.34)}
                            fill="#08090c"
                            fillOpacity={dimmed ? 0.3 : 0.88}
                          />
                        )}
                        {node.type === "ioc" && (
                          <circle
                            r={Math.max(1, radius * 0.3)}
                            fill="#eef0f4"
                            fillOpacity={dimmed ? 0.2 : 0.8}
                          />
                        )}
                        {labelVisible && (
                          <text
                            y={labelY}
                            textAnchor="middle"
                            className="pointer-events-none"
                            style={{
                              fill: isActive ? "#eef0f4" : "#9aa4b6",
                              fontSize: isActive ? 10.5 : 9.5,
                              fontWeight: isActive ? 700 : 500,
                              fontFamily: "var(--font-sans)",
                              paintOrder: "stroke",
                              stroke: "#08090c",
                              strokeWidth: 3,
                              strokeLinejoin: "round",
                            }}
                          >
                            {shorten(
                              node.type === "ioc"
                                ? node.label
                                : node.type === "analysis"
                                  ? node.label.replace("ANL-", "")
                                  : node.label,
                              node.type === "ioc" ? 30 : 38,
                            )}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </g>
              </g>
            </svg>

            {visibleNodes.length === 0 && (
              <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-surface-0/60 px-6 text-center">
                <span className="text-sm font-semibold text-ink-1">
                  {nodes.length === 0
                    ? "No completed analyses yet"
                    : "No evidence matches the current filters"}
                </span>
                <span className="max-w-sm text-[11.5px] leading-relaxed text-ink-3">
                  {nodes.length === 0
                    ? "Submit and complete a sample analysis to populate the graph."
                    : "Re-enable a layer, show unscored telemetry, or clear the neighborhood focus."}
                </span>
                {nodes.length === 0 ? (
                  <Link to="/samples" className={btnPrimary}>
                    Open samples
                  </Link>
                ) : (
                  <button type="button" className={btnGhost} onClick={resetFilters}>
                    Reset filters
                  </button>
                )}
              </div>
            )}

            <div className="pointer-events-none absolute bottom-2 left-3 flex items-center gap-3 text-[9px] text-ink-3">
              <span className="flex items-center gap-1">
                <span className="h-px w-4 bg-ink-3/70" /> stored relationship
              </span>
              <span className="flex items-center gap-1">
                <span className="h-px w-4 border-t border-dashed border-ink-3/70" /> unscored
              </span>
              <span className="hidden sm:inline">scroll to zoom · drag to pan</span>
            </div>
          </div>

          {data.truncated.length > 0 && (
            <div className="border-t border-amber-500/20 bg-amber-muted/20 px-3 py-2 text-[9.5px] leading-relaxed text-amber">
              <span className="font-bold uppercase tracking-wider">Bounded for legibility.</span>{" "}
              {data.truncated.slice(0, 3).map((item, index) => (
                <span key={item.analysis_id}>
                  {index > 0 && " · "}
                  <button
                    type="button"
                    onClick={() => selectNode(`analysis:${item.analysis_id}`, true)}
                    className="underline decoration-amber/40 underline-offset-2 hover:decoration-amber"
                  >
                    {item.analysis_id}: {item.shown} of {item.total.toLocaleString()}{" "}
                    indicators drawn
                  </button>
                </span>
              ))}
              {data.truncated.length > 3 && (
                <span> · +{data.truncated.length - 3} more analysis cuts</span>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-edge-1 px-3 py-2 text-[9.5px] text-ink-3">
            <span>
              Source: {data.source} · generated {generated}
            </span>
            <span className="hash-mono">
              {data.stats.analyses_with_telemetry}/{data.stats.analyses} analyses with linked telemetry
            </span>
          </div>
        </section>

        {/* ── Inspector ─────────────────────────────────────────────── */}
        <aside className="order-3 xl:sticky xl:top-4">
          {hasSelection && selected ? (
            <div className="max-h-[calc(100vh-2rem)] overflow-y-auto rounded-xl border border-edge-1 bg-surface-1/60">
              <div className="border-b border-edge-1 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[9px] font-bold uppercase tracking-[0.14em] ${TYPE_META[selected.type].chip}`}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ background: TYPE_META[selected.type].color }}
                      />
                      {TYPE_META[selected.type].label}
                    </span>
                    <h2 className="display mt-2 break-words text-[17px] font-bold leading-snug text-ink-0">
                      {selected.label}
                    </h2>
                    {selected.sublabel && (
                      <div className="hash-mono mt-1 break-all text-[10px] text-ink-3">
                        {selected.sublabel}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedId(null)}
                    className="shrink-0 rounded p-1 text-ink-3 transition hover:bg-surface-3 hover:text-ink-1"
                    aria-label="Clear selection"
                  >
                    <Glyph path={GLYPHS.close} className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-2">
                  {selected.type === "sample" || selected.type === "analysis" ? (
                    <VerdictBadge value={text(selected.meta.verdict, "UNKNOWN")} />
                  ) : null}
                  {selected.type === "detection" ||
                  selected.type === "yara" ||
                  selected.type === "case" ? (
                    <SeverityBadge
                      value={text(selected.risk_level || selected.meta.severity, "INFO")}
                    />
                  ) : null}
                  {typeof selected.risk === "number" && (
                    <span className="hash-mono text-[9.5px] text-ink-3">
                      {selected.risk.toFixed(1)}/100
                    </span>
                  )}
                </div>

                {typeof selected.risk === "number" && (
                  <div className="mt-3">
                    <RiskMeter
                      score={selected.risk}
                      level={selected.risk_level || "Unknown"}
                      showTicks={false}
                    />
                  </div>
                )}
              </div>

              <div className="border-b border-edge-1 p-4">
                <dl className="space-y-2">
                  {selectedFacts.map((fact) => (
                    <div
                      key={fact.label}
                      className={
                        fact.full
                          ? "space-y-0.5"
                          : "grid grid-cols-[104px_minmax(0,1fr)] items-baseline gap-2"
                      }
                    >
                      <dt className="text-[9px] font-bold uppercase tracking-[0.12em] text-ink-3">
                        {fact.label}
                      </dt>
                      <dd
                        className={`${fact.mono ? "hash-mono" : ""} break-words text-[11px] leading-relaxed text-ink-1`}
                      >
                        {fact.value}
                      </dd>
                    </div>
                  ))}
                </dl>

                {selectedEvidence.length > 0 && (
                  <div className="mt-3">
                    <div className="text-[9px] font-bold uppercase tracking-[0.12em] text-ink-3">
                      Persisted evidence
                    </div>
                    <div className="mt-1.5 space-y-1">
                      {selectedEvidence.map((line, index) => (
                        <div
                          key={`${line}-${index}`}
                          className="hash-mono max-h-20 overflow-y-auto rounded border border-edge-1 bg-surface-0/60 px-2 py-1 text-[9px] leading-relaxed text-ink-2"
                        >
                          {line}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {selected.href && (
                  <Link
                    to={selected.href}
                    className={`${btnGhost} mt-3 w-full justify-center`}
                  >
                    {linkLabel}
                    <Glyph path={GLYPHS.arrow} className="h-3.5 w-3.5" />
                  </Link>
                )}
              </div>

              <div className="p-4">
                <div className="flex items-center justify-between">
                  <span className="text-[9px] font-bold uppercase tracking-[0.14em] text-ink-3">
                    Connected evidence
                  </span>
                  <span className="hash-mono text-[9px] text-ink-3">
                    {neighbors.length} link{neighbors.length === 1 ? "" : "s"}
                  </span>
                </div>

                {neighborGroups.length === 0 ? (
                  <p className="mt-2 text-[10.5px] leading-relaxed text-ink-3">
                    No stored relationship reaches this node yet.
                  </p>
                ) : (
                  <div className="mt-2 space-y-3">
                    {neighborGroups.map((group) => (
                      <div key={group.relation}>
                        <div className="mb-1 flex items-center justify-between gap-2">
                          <span className="text-[9px] font-semibold uppercase tracking-[0.1em] text-ink-2">
                            {group.relation}
                          </span>
                          <span className="hash-mono text-[8.5px] text-ink-3">
                            {group.items.length}
                          </span>
                        </div>
                        <div className="space-y-0.5">
                          {group.items.slice(0, 8).map(({ node, edge }) => (
                            <button
                              key={`${edge.id}-${node.id}`}
                              type="button"
                              onClick={() => selectNode(node.id, true)}
                              className={`flex w-full items-start gap-2 rounded-md px-1.5 py-1.5 text-left transition hover:bg-surface-3/60 ${
                                edge.weak ? "opacity-60" : ""
                              }`}
                              title={edge.provenance}
                            >
                              <span
                                className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full"
                                style={{ background: TYPE_META[node.type].color }}
                              />
                              <span className="min-w-0 flex-1">
                                <span className="block truncate text-[10.5px] font-semibold text-ink-1">
                                  {node.label}
                                </span>
                                <span className="mt-0.5 block truncate text-[8.5px] text-ink-3">
                                  {TYPE_META[node.type].label}
                                  {node.sublabel ? ` · ${node.sublabel}` : ""}
                                </span>
                                <span className="mt-0.5 block truncate text-[8.5px] italic text-ink-3">
                                  {edge.provenance}
                                </span>
                              </span>
                            </button>
                          ))}
                          {group.items.length > 8 && (
                            <div className="px-1.5 pt-0.5 text-[9px] text-ink-3">
                              +{group.items.length - 8} more in this relationship
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-edge-1 bg-surface-1/60 p-4">
              <div className="text-[9px] font-bold uppercase tracking-[0.16em] text-ink-3">
                Inspector
              </div>
              <h2 className="display mt-2 text-[15px] font-bold text-ink-0">
                Trace the evidence
              </h2>
              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-2">
                Click any node to see its persisted fields, the relationships that
                connect it, and the exact provenance stored on every edge.
              </p>
              <div className="mt-4 space-y-1.5">
                {NODE_TYPES.map((type) => (
                  <div key={type} className="flex items-center gap-2 text-[10.5px]">
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ background: TYPE_META[type].color }}
                    />
                    <span className="text-ink-2">{TYPE_META[type].label}</span>
                    <span className="ml-auto hash-mono text-ink-3">{counts[type]}</span>
                  </div>
                ))}
              </div>
              <div className="mt-4 rounded-lg border border-edge-1 bg-surface-0/50 px-2.5 py-2">
                <div className="text-[9px] font-bold uppercase tracking-[0.12em] text-ink-3">
                  Reading the graph
                </div>
                <p className="mt-1 text-[10px] leading-relaxed text-ink-3">
                  Solid links are scored or directly observed. Dashed links are
                  unscored telemetry and must be verified before they are acted on.
                </p>
              </div>
            </div>
          )}
        </aside>
      </div>

      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-edge-1 pt-4 text-[9.5px] text-ink-3">
        <span>
          {data.stats.indicators.toLocaleString()} drawn indicators from{" "}
          {data.stats.indicators_total.toLocaleString()} eligible;{" "}
          {data.stats.shared_indicators_total} shared across at least two analyses.
        </span>
        <span className="hash-mono">Nexus · read-only · persisted rows only</span>
      </footer>
    </div>
  );
}
