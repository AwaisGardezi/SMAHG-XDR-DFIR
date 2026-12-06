import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";

/* ══════════════════════════════════════════════════════════════════════════
   Toasts — transient confirmation for writes.

   Inline banners force a layout decision on every page and are easy to miss
   when the affected row is off-screen. A toast confirms the action wherever
   the analyst happens to be looking, and disappears on its own.
   ══════════════════════════════════════════════════════════════════════════ */

export type ToastTone = "success" | "error" | "info";

type ToastInput = { tone: ToastTone; message: string; detail?: string };
type ToastItem = ToastInput & { id: number };

type ToastApi = {
  success: (message: string, detail?: string) => void;
  error: (message: string, detail?: string) => void;
  info: (message: string, detail?: string) => void;
};

const ToastCtx = createContext<ToastApi | null>(null);

/** `useToast()` → `toast.success("…")`, `toast.error("…")`, `toast.info("…")`. */
export function useToast(): ToastApi {
  const ctx = useContext(ToastCtx);
  if (!ctx) throw new Error("useToast must be called inside <ToastProvider>");
  return ctx;
}

const TONE: Record<ToastTone, { border: string; glow: string; text: string; glyph: string; ms: number }> = {
  success: {
    border: "border-emerald-500/40",
    glow: "bg-green",
    text: "text-green",
    glyph: "M3.5 8.5l3 3 6-7",
    ms: 4200,
  },
  error: {
    border: "border-red-500/40",
    glow: "bg-red",
    text: "text-red",
    glyph: "M8 4v5M8 11.5v.5",
    ms: 7000,
  },
  info: {
    border: "border-accent/40",
    glow: "bg-accent",
    text: "text-accent",
    glyph: "M8 7.5v4.5M8 4.5v.5",
    ms: 4200,
  },
};

function ToastRow({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  const t = TONE[item.tone];
  const [leaving, setLeaving] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  const close = useCallback(() => {
    setLeaving(true);
    // Let the exit transition finish before unmounting.
    timer.current = window.setTimeout(() => onDismiss(item.id), 160);
  }, [item.id, onDismiss]);

  useEffect(() => {
    const id = window.setTimeout(close, t.ms);
    return () => {
      window.clearTimeout(id);
      if (timer.current) window.clearTimeout(timer.current);
    };
  }, [close, t.ms]);

  return (
    <div
      role={item.tone === "error" ? "alert" : "status"}
      className={`pointer-events-auto flex w-[21rem] max-w-[calc(100vw-2rem)] items-start gap-3 rounded-xl border ${t.border} bg-surface-3/95 p-3.5 shadow-xl shadow-black/40 backdrop-blur-md transition-all duration-150 ${
        leaving ? "translate-y-1 opacity-0" : "translate-y-0 opacity-100"
      }`}
    >
      <span className={`mt-0.5 shrink-0 ${t.text}`}>
        <svg
          viewBox="0 0 16 16"
          className="h-4 w-4"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden
        >
          <path d={t.glyph} />
        </svg>
      </span>

      <div className="min-w-0 flex-1">
        <div className={`text-[12.5px] font-semibold ${t.text}`}>{item.message}</div>
        {item.detail && (
          <div className="mt-1 break-words text-[11px] leading-relaxed text-ink-2">
            {item.detail}
          </div>
        )}
      </div>

      <button
        type="button"
        onClick={close}
        aria-label="Dismiss notification"
        className="-mr-1 -mt-1 shrink-0 rounded-md p-1.5 text-ink-3 transition-colors hover:text-ink-0"
      >
        <svg
          viewBox="0 0 16 16"
          className="h-3 w-3"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          aria-hidden
        >
          <path d="M4 4l8 8M12 4l-8 8" />
        </svg>
      </button>
    </div>
  );
}

function ToastHost({ items, onDismiss }: { items: ToastItem[]; onDismiss: (id: number) => void }) {
  return (
    <div
      className="pointer-events-none fixed bottom-4 right-4 z-[80] flex flex-col-reverse gap-2.5"
      aria-live="polite"
      aria-atomic="false"
    >
      {items.map((item) => (
        <ToastRow key={item.id} item={item} onDismiss={onDismiss} />
      ))}
    </div>
  );
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const push = useCallback((t: ToastInput) => {
    // Keep at most four on screen; the oldest yields to the newest.
    setItems((prev) => [...prev, { ...t, id: Date.now() + Math.random() }].slice(-4));
  }, []);

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((x) => x.id !== id));
  }, []);

  const api: ToastApi = {
    success: (message, detail) => push({ tone: "success", message, detail }),
    error: (message, detail) => push({ tone: "error", message, detail }),
    info: (message, detail) => push({ tone: "info", message, detail }),
  };

  return (
    <ToastCtx.Provider value={api}>
      {children}
      <ToastHost items={items} onDismiss={dismiss} />
    </ToastCtx.Provider>
  );
}
