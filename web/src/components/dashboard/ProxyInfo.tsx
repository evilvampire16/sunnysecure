type AnyRecord = Record<string, any>;

function proxyDisplay(line?: string | null, label?: string | null): string {
  const raw = String(line || "").trim();
  if (!raw) return "Not set";
  const parts = raw.split(":");
  const endpoint = parts.length >= 2 ? `${parts[0]}:${parts[1]}` : raw;
  const tag = String(label || "").trim();
  return tag ? `${tag} — ${endpoint}` : endpoint;
}

export function ProxyInfoPanel({ detail }: { detail: AnyRecord }) {
  const currentLine = detail.account_proxy || null;
  const usedLine = detail.secure_proxy_used || detail.ms_proxy_used || null;
  const current = proxyDisplay(currentLine, detail.account_proxy_label);
  const used = proxyDisplay(usedLine, detail.secure_proxy_used_label);
  return (
    <section className="space-y-3 rounded-lg border border-border bg-card p-4">
      <div>
        <h2 className="font-display text-lg font-semibold">Proxy</h2>
        <p className="mt-0.5 text-sm text-muted-foreground">
          Current per-account proxy assignment and the proxy used when the account was secured.
        </p>
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        <div
          className="rounded-lg border border-border/70 bg-background/40 px-3 py-2"
          title={currentLine || undefined}
        >
          <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
            Account proxy
          </div>
          <div className="mt-1 break-all font-mono text-xs text-foreground">
            {current}
          </div>
        </div>
        <div
          className="rounded-lg border border-border/70 bg-background/40 px-3 py-2"
          title={usedLine || undefined}
        >
          <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
            Used to secure
          </div>
          <div className="mt-1 break-all font-mono text-xs text-foreground">
            {used}
          </div>
        </div>
      </div>
    </section>
  );
}
