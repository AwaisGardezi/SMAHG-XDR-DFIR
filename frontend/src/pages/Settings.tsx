import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { Card, ListSkeleton, PageHeader } from "../components";

interface APIKeyStatus {
  provider: string;
  configured: boolean;
  key_preview: string;
  created_at: string | null;
}

const PROVIDERS = [
  {
    id: "malwarebazaar",
    name: "MalwareBazaar",
    description: "abuse.ch — malware sample feed, lookups, and imports",
    get_key_url: "https://auth.abuse.ch/",
    get_key_label: "Get free key at auth.abuse.ch",
  },
  {
    id: "abusech",
    name: "abuse.ch (URLhaus / ThreatFox)",
    description: "abuse.ch — malicious URL feed and IOC intelligence (same key as MalwareBazaar)",
    get_key_url: "https://auth.abuse.ch/",
    get_key_label: "Get free key at auth.abuse.ch",
  },
  {
    id: "virustotal",
    name: "VirusTotal",
    description: "VirusTotal — file hash analysis, verdicts, and engine detection ratios",
    get_key_url: "https://www.virustotal.com/gui/join-us",
    get_key_label: "Get free key at virustotal.com",
  },
];

function KeyCard({
  provider,
  status,
  onSave,
  onDelete,
}: {
  provider: (typeof PROVIDERS)[number];
  status: APIKeyStatus | undefined;
  onSave: (provider: string, key: string) => Promise<void>;
  onDelete: (provider: string) => Promise<void>;
}) {
  const [value, setValue] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [isError, setIsError] = useState(false);

  const configured = status?.configured ?? false;

  const handleSave = async () => {
    if (!value.trim()) return;
    setBusy(true);
    setMsg("");
    try {
      await onSave(provider.id, value.trim());
      setMsg("Key saved successfully");
      setIsError(false);
      setValue("");
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Failed to save key");
      setIsError(true);
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    setBusy(true);
    setMsg("");
    try {
      await onDelete(provider.id);
      setMsg("Key removed");
      setIsError(false);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Failed to remove key");
      setIsError(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <div className="p-5">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-[15px] font-bold text-ink-0">{provider.name}</h3>
            <p className="mt-1 text-[12px] text-ink-3">{provider.description}</p>
          </div>
          <span
            className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
              configured
                ? "bg-emerald-500/15 text-emerald-400"
                : "bg-amber-500/15 text-amber-400"
            }`}
          >
            {configured ? "Configured" : "Not Configured"}
          </span>
        </div>

        {configured && status?.key_preview && (
          <div className="mt-3 rounded-lg border border-edge-1 bg-surface-1/50 px-3 py-2 text-[12px] font-mono text-ink-2">
            Key: {status.key_preview}
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-end gap-3">
          <div className="min-w-[300px] flex-1">
            <label className="mb-1 block text-[11px] font-semibold text-ink-3">
              {configured ? "Replace with new key" : "API Key"}
            </label>
            <div className="flex gap-2">
              <input
                type={show ? "text" : "password"}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleSave()}
                placeholder={configured ? "Enter new key to replace..." : "Paste your API key..."}
                className="w-full rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 font-mono text-sm text-ink-0 placeholder:text-ink-3 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
              />
              <button
                onClick={() => setShow(!show)}
                className="rounded-lg border border-edge-2 bg-surface-1/70 px-3 py-2 text-[12px] text-ink-3 transition hover:text-ink-1"
              >
                {show ? "Hide" : "Show"}
              </button>
            </div>
          </div>
          <div className="flex gap-2">
            <button
              onClick={handleSave}
              disabled={busy || !value.trim()}
              className="rounded-lg bg-accent px-4 py-2 text-[12px] font-bold text-surface-0 transition hover:brightness-110 disabled:opacity-50"
            >
              {busy ? "Saving..." : configured ? "Update Key" : "Save Key"}
            </button>
            {configured && (
              <button
                onClick={handleDelete}
                disabled={busy}
                className="rounded-lg border border-red-500/30 px-4 py-2 text-[12px] font-bold text-red-400 transition hover:bg-red-muted disabled:opacity-50"
              >
                Remove
              </button>
            )}
          </div>
        </div>

        {msg && (
          <div className={`mt-2 text-[12px] ${isError ? "text-red-400" : "text-emerald-400"}`}>
            {msg}
          </div>
        )}

        <div className="mt-3">
          <a
            href={provider.get_key_url}
            target="_blank"
            rel="noopener noreferrer"
            className="text-[11px] font-semibold text-accent/80 underline decoration-accent/30 hover:text-accent"
          >
            {provider.get_key_label} →
          </a>
        </div>
      </div>
    </Card>
  );
}

export default function Settings() {
  const [keys, setKeys] = useState<APIKeyStatus[]>([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const data = await api.getAPIKeyStatus();
      setKeys(data);
    } catch (e) {
      console.error("Failed to load API key status", e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleSave = async (provider: string, apiKey: string) => {
    await api.saveAPIKey(provider, apiKey);
    await load();
  };

  const handleDelete = async (provider: string) => {
    await api.deleteAPIKey(provider);
    await load();
  };

  const configuredCount = keys.filter((k) => k.configured).length;

  return (
    <div className="p-5 sm:p-8 space-y-7 max-w-[1000px]">
      <PageHeader
        kicker="Account"
        title="API Key Settings"
        desc="Add your own API keys for each threat intelligence provider. All users must configure their own keys to access feeds and lookups."
      />

      {loading ? (
        <ListSkeleton rows={4} label="Loading settings…" />
      ) : (
        <>
          <div className="flex items-center gap-4 rounded-xl border border-edge-1 bg-surface-1/40 px-4 py-3">
            <div className="text-[13px] text-ink-2">
              <span className="font-bold text-ink-0">{configuredCount}</span> of{" "}
              <span className="font-bold text-ink-0">{PROVIDERS.length}</span> providers configured
            </div>
            {configuredCount === PROVIDERS.length && (
              <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-bold text-emerald-400">
                All Set
              </span>
            )}
          </div>

          <div className="space-y-4">
            {PROVIDERS.map((p) => (
              <KeyCard
                key={p.id}
                provider={p}
                status={keys.find((k) => k.provider === p.id)}
                onSave={handleSave}
                onDelete={handleDelete}
              />
            ))}
          </div>
        </>
      )}
    </div>
  );
}
