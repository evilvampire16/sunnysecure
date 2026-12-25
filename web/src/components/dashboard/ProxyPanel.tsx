import { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  Loader2,
  Network,
  Plus,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { authHeaders } from "./context";
import { SimpleSelect } from "@/components/ui/select";

type ProxyResult = {
  line?: string;
  ok: boolean;
  status: number | null;
  detail: string;
  latency_ms: number | null;
  tested_at: string;
};

type ProxySettings = {
  enabled: boolean;
  rotate_ssid: boolean;
  scheme: string;
  proxies: string[];
  assignments: Record<string, string>;
  labels: Record<string, string>;
  health?: { tested_at?: string; results?: Record<string, ProxyResult> };
};

type AssignmentRow = { email: string; proxy: string };

export function ProxyPanel() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [rotateSsid, setRotateSsid] = useState(true);
  const [scheme, setScheme] = useState("http");
  const [proxiesText, setProxiesText] = useState("");
  const [assignments, setAssignments] = useState<AssignmentRow[]>([]);
  const [labels, setLabels] = useState<Record<string, string>>({});
  const [testResults, setTestResults] = useState<Record<string, ProxyResult>>({});
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    fetch("/api/settings/proxy", { headers: authHeaders() })
      .then(async (res) => {
        if (!res.ok) throw new Error("Failed to load proxy settings");
        const d: ProxySettings = await res.json();
        setEnabled(!!d.enabled);
        setRotateSsid(!!d.rotate_ssid);
        setScheme(d.scheme || "http");
        setProxiesText((d.proxies || []).join("\n"));
        setLabels(d.labels || {});
        setTestResults(d.health?.results || {});
        setAssignments(
          Object.entries(d.assignments || {}).map(([email, proxy]) => ({
            email,
            proxy,
          })),
        );
      })
      .catch(() => toast.error("Failed to load proxy settings"))
      .finally(() => setLoading(false));
  }, []);

  const proxyLines = proxiesText
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

  async function testProxies() {
    if (proxyLines.length === 0) {
      toast.error("Add at least one proxy line first");
      return;
    }
    setTesting(true);
    try {
      const res = await fetch("/api/settings/proxy/test", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ proxies: proxyLines }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        toast.error(data?.detail || "Failed to test proxies");
        return;
      }
      const results: ProxyResult[] = data?.results || [];
      const next: Record<string, ProxyResult> = {};
      for (const result of results) {
        if (result.line) next[result.line] = result;
      }
      setTestResults(next);
      const okCount = results.filter((r) => r.ok).length;
      if (okCount === results.length) {
        toast.success(`All ${results.length} proxies passed`);
      } else {
        toast.error(`${results.length - okCount} of ${results.length} proxies failed`);
      }
    } catch {
      toast.error("Proxy test request failed");
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    setSaving(true);
    const body = {
      enabled,
      rotate_ssid: rotateSsid,
      scheme,
      proxies: proxyLines,
      assignments: Object.fromEntries(
        assignments
          .map(
            (row) =>
              [row.email.trim().toLowerCase(), row.proxy.trim()] as const,
          )
          .filter(([email, proxy]) => email && proxy),
      ),
      labels: Object.fromEntries(
        proxyLines
          .map((line) => [line, (labels[line] || "").trim()] as const)
          .filter(([, label]) => label),
      ),
    };
    const res = await fetch("/api/settings/proxy", {
      method: "PUT",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify(body),
    });
    if (res.ok) {
      toast.success("Proxy settings saved");
    } else {
      const data = await res.json().catch(() => null);
      toast.error(data?.detail || "Failed to save proxy settings");
    }
    setSaving(false);
  }

  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col space-y-6 pb-10">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
          Proxy Settings
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Residential proxy pool used by login, recovery, cloudscraper, and
          per-account overrides.
        </p>
      </div>

      <section className="rounded-lg border border-border bg-card p-6  space-y-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-5 w-5 text-[--primary]" />
            <h2 className="font-display text-lg font-semibold">Proxy Pool</h2>
          </div>
          <button
            type="button"
            onClick={testProxies}
            disabled={testing || proxyLines.length === 0}
            className="inline-flex items-center gap-2 rounded-lg border border-border bg-background px-3 py-2 text-sm font-medium transition hover:bg-card disabled:opacity-60"
          >
            {testing ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <ShieldCheck className="h-4 w-4" />
            )}
            Test Proxies
          </button>
        </div>

        <div className="flex items-center justify-between rounded-lg border border-border bg-background px-4 py-3">
          <div>
            <p className="text-sm font-medium">Enable Proxy Pool</p>
            <p className="text-xs text-muted-foreground">
              Randomly picks one proxy from the list below for accounts without
              an assignment.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setEnabled((v) => !v)}
            className={`relative h-6 w-11 rounded-full transition ${enabled ? "bg-green-500" : "bg-zinc-600"}`}
          >
            <span
              className={`absolute left-0.5 top-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform ${enabled ? "translate-x-5" : "translate-x-0"}`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between rounded-lg border border-border bg-background px-4 py-3">
          <div>
            <p className="text-sm font-medium">Rotate Sticky Session</p>
            <p className="text-xs text-muted-foreground">
              Mints a fresh SSID/session token per attempt for Niceproxy,
              VaultProxies, and IPRoyal formats.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setRotateSsid((v) => !v)}
            className={`relative h-6 w-11 rounded-full transition ${rotateSsid ? "bg-green-500" : "bg-zinc-600"}`}
          >
            <span
              className={`absolute left-0.5 top-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform ${rotateSsid ? "translate-x-5" : "translate-x-0"}`}
            />
          </button>
        </div>

        <div className="space-y-2">
          <label className="block text-sm font-medium">Scheme</label>
          <SimpleSelect
            value={scheme}
            onValueChange={setScheme}
            title="Proxy scheme"
            options={[
              { value: "http", label: "http" },
              { value: "https", label: "https" },
              { value: "socks5", label: "socks5" },
              { value: "socks5h", label: "socks5h" },
            ]}
          />
        </div>

        <div className="space-y-2">
          <label className="block text-sm font-medium">
            Proxies{" "}
            <span className="text-muted-foreground">
              (one per line: host:port:user:pass)
            </span>
          </label>
          <textarea
            value={proxiesText}
            onChange={(e) => setProxiesText(e.target.value)}
            rows={7}
            placeholder={
              "gate.niceproxy.io:8080:user123-ssid-abc123-sst-60:pass123\ngw.vaultproxies.com:9000:acct-s-xyz999-ttl-3600:pass456"
            }
            className="w-full rounded-lg border border-border bg-background px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
          />
        </div>

        {proxyLines.length > 0 && (
          <div className="space-y-2">
            <label className="block text-sm font-medium">
              Proxy Labels{" "}
              <span className="text-muted-foreground">
                (optional — shown in dropdowns so you know which account/proxy
                this is)
              </span>
            </label>
            <div className="space-y-2">
              {proxyLines.map((line, i) => {
                const result = testResults[line];
                return (
                  <div
                    key={i}
                    className="flex flex-col gap-2 rounded-lg border border-border bg-background p-3 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <span className="block break-all font-mono text-[11px] text-muted-foreground">
                        {line}
                      </span>
                      {result && (
                        <span
                          className={`inline-flex flex-wrap items-center gap-1.5 text-[11px] ${result.ok ? "text-green-500" : "text-red-400"}`}
                        >
                          {result.ok ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5 shrink-0" />
                          )}
                          <span className="font-semibold">
                            {result.ok ? "OK" : "FAIL"}
                          </span>
                          <span className="break-all text-muted-foreground">
                            {result.detail}
                          </span>
                        </span>
                      )}
                    </div>
                    <input
                      type="text"
                      value={labels[line] || ""}
                      onChange={(e) =>
                        setLabels((prev) => ({ ...prev, [line]: e.target.value }))
                      }
                      placeholder="e.g. account@outlook.com / seller name"
                      maxLength={60}
                      className="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30 sm:w-72"
                    />
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="button"
            onClick={save}
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-primary px-5 py-2.5 text-sm font-semibold text-primary-foreground  transition-colors hover:bg-primary/90 disabled:opacity-60"
          >
            {saving ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Check className="h-4 w-4" />
            )}
            Save Proxy Settings
          </button>
        </div>
      </section>

      <section className="rounded-lg border border-border bg-card p-6  space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-semibold">
              Per-Account Proxy Assignments
            </h2>
            <p className="text-xs text-muted-foreground">
              Assigned proxy is used for that email everywhere (dashboard,
              Discord, autobuy) even when the pool is disabled.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              setAssignments((rows) => [...rows, { email: "", proxy: "" }])
            }
            className="inline-flex items-center gap-2 rounded-lg border border-border bg-background px-3 py-2 text-sm font-medium transition hover:bg-card"
          >
            <Plus className="h-4 w-4" /> Add
          </button>
        </div>

        {assignments.length === 0 ? (
          <p className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-sm text-muted-foreground">
            No per-account assignments yet.
          </p>
        ) : (
          <div className="space-y-3">
            {assignments.map((row, i) => (
              <div
                key={i}
                className="flex flex-col gap-2 rounded-lg border border-border bg-background p-3 sm:flex-row sm:items-center"
              >
                <input
                  type="email"
                  value={row.email}
                  onChange={(e) => {
                    const next = [...assignments];
                    next[i] = { ...next[i], email: e.target.value };
                    setAssignments(next);
                  }}
                  placeholder="account@outlook.com"
                  className="min-w-0 flex-1 rounded-lg border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                />
                <input
                  type="text"
                  list="proxy-lines"
                  value={row.proxy}
                  onChange={(e) => {
                    const next = [...assignments];
                    next[i] = { ...next[i], proxy: e.target.value };
                    setAssignments(next);
                  }}
                  placeholder="host:port:user:pass"
                  className="min-w-0 flex-[1.4] rounded-lg border border-border bg-background px-3 py-2 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                />
                <button
                  type="button"
                  onClick={() =>
                    setAssignments((rows) => rows.filter((_, idx) => idx !== i))
                  }
                  className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-border text-muted-foreground transition hover:text-red-400"
                  aria-label="Remove assignment"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}
        <datalist id="proxy-lines">
          {proxyLines.map((line, i) => (
            <option key={i} value={line} />
          ))}
        </datalist>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={save}
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-primary px-5 py-2.5 text-sm font-semibold text-primary-foreground  transition-colors hover:bg-primary/90 disabled:opacity-60"
          >
            {saving ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Check className="h-4 w-4" />
            )}
            Save Assignments
          </button>
        </div>
      </section>
    </div>
  );
}
