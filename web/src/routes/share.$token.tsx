import { createFileRoute } from "@tanstack/react-router";
import { useState, useEffect, type ReactNode } from "react";
import { ArrowRight, Check, ChevronDown, Copy, Eye, EyeOff, Lock, X } from "lucide-react";

export const Route = createFileRoute("/share/$token")({
  head: () => ({
    meta: [
      { title: "Shared record · AutoSecure" },
      { name: "description", content: "View a shared AutoSecure account record." },
    ],
  }),
  component: ShareView,
});

function ShareHeader() {
  return (
    <header className="border-b border-border px-6 py-5 sm:px-10">
      <div className="mx-auto flex max-w-5xl items-center justify-between gap-4">
        <a href="/" className="flex items-center gap-3">
          <span className="grid h-8 w-8 place-items-center rounded-md border border-border bg-card text-primary">
            <Lock className="h-4 w-4" aria-hidden />
          </span>
          <span className="font-display text-lg font-bold tracking-tight">AutoSecure</span>
        </a>
        <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted-foreground">
          Shared record
        </span>
      </div>
    </header>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        }).catch(() => {});
      }}
      aria-label={copied ? `${label} copied` : `Copy ${label}`}
      title={copied ? "Copied" : `Copy ${label}`}
      className="grid h-7 w-7 shrink-0 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-primary"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-accent" aria-hidden /> : <Copy className="h-3.5 w-3.5" aria-hidden />}
    </button>
  );
}

function Field({
  label,
  value,
  mono,
  copy = true,
}: {
  label: string;
  value: string;
  mono?: boolean;
  copy?: boolean;
}) {
  const hasValue = value.trim().length > 0 && value !== "—";
  return (
    <div className="border-b border-r border-border bg-card p-4">
      <dt className="font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </dt>
      <dd className="mt-1.5 flex items-start justify-between gap-2">
        <span
          className={`min-w-0 break-words text-sm text-foreground ${mono ? "font-mono" : ""} ${
            hasValue ? "" : "text-muted-foreground"
          }`}
        >
          {hasValue ? value : "—"}
        </span>
        {copy && hasValue && <CopyButton text={value} label={label} />}
      </dd>
    </div>
  );
}

function FieldGrid({ children }: { children: ReactNode }) {
  return <dl className="grid grid-cols-1 border-l border-t border-border sm:grid-cols-2 lg:grid-cols-3">{children}</dl>;
}

function AccordionSection({ label, items }: { label: string; items: unknown[] }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-border">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-muted/40"
      >
        <span className="flex items-center gap-3">
          <span className="font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-foreground">
            {label}
          </span>
          <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
            {items.length}
          </span>
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-180" : ""}`}
          aria-hidden
        />
      </button>
      {open && (
        <div className="space-y-2 border-t border-border bg-background px-4 py-3">
          {items.map((item, i) => (
            <pre
              key={i}
              className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-border bg-card p-3 font-mono text-xs leading-relaxed text-foreground"
            >
              {typeof item === "object" && item !== null
                ? Object.entries(item).map(([k, v]) => `${k}: ${v}`).join("\n")
                : String(item)}
            </pre>
          ))}
        </div>
      )}
    </div>
  );
}

export function ShareView() {
  const { token } = Route.useParams();
  const [state, setState] = useState<"loading" | "password" | "view" | "error">("loading");
  const [account, setAccount] = useState<any>(null);
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    fetch(`/api/share/${token}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }).then(async (res) => {
      if (res.status === 401) {
        setState("password");
      } else if (res.ok) {
        const data = await res.json();
        setAccount(data);
        setState("view");
      } else {
        const body = await res.json().catch(() => null);
        setError(body?.detail || "The link is invalid, expired, or was removed.");
        setState("error");
      }
    }).catch(() => {
      setError("The account record could not be loaded. Check the connection and try again.");
      setState("error");
    });
  }, [token]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch(`/api/share/${token}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.detail || "That password is incorrect.");
      }
      const data = await res.json();
      setAccount(data);
      setState("view");
    } catch (err) {
      setError(err instanceof Error ? err.message : "The request failed. Try again.");
    } finally {
      setSubmitting(false);
    }
  }

  function parseList(v: unknown): unknown[] | null {
    if (v == null || v === undefined) return null;
    if (Array.isArray(v)) return v.length ? v : null;
    if (typeof v === "string") {
      if (v === "[]" || v === "{}" || !v.trim()) return null;
      try {
        const p = JSON.parse(v);
        return Array.isArray(p) ? (p.length ? p : null) : [p];
      } catch {
        return null;
      }
    }
    return null;
  }

  if (state === "loading") {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <ShareHeader />
        <main className="mx-auto w-full max-w-5xl px-6 py-16 sm:px-10 sm:py-20" role="status" aria-live="polite">
          <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-primary">Shared record</p>
          <h1 className="mt-3 font-display text-4xl font-bold tracking-[-0.03em] sm:text-5xl">
            Loading the account record.
          </h1>
          <p className="mt-3 text-sm text-muted-foreground">This usually takes a moment.</p>
          <div className="mt-10 grid max-w-2xl gap-3" aria-hidden>
            <div className="h-3 w-2/3 rounded bg-muted" />
            <div className="h-3 w-1/2 rounded bg-muted" />
            <div className="h-3 w-4/5 rounded bg-muted" />
          </div>
        </main>
      </div>
    );
  }

  if (state === "error") {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <ShareHeader />
        <main className="mx-auto w-full max-w-5xl px-6 py-16 sm:px-10 sm:py-20">
          <div className="max-w-xl">
            <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-primary">Shared record</p>
            <h1 className="mt-3 font-display text-4xl font-bold leading-[1] tracking-[-0.03em] sm:text-5xl">
              This share link is not available.
            </h1>
            <p className="mt-4 text-[15px] leading-relaxed text-muted-foreground">
              {error || "The link is invalid, expired, or was removed."}
            </p>
            <a
              href="/"
              className="mt-8 inline-flex h-11 items-center justify-center gap-2 rounded-md bg-primary px-5 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90"
            >
              Go to sign in
              <ArrowRight className="h-4 w-4" aria-hidden />
            </a>
          </div>
        </main>
      </div>
    );
  }

  if (state === "password") {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <ShareHeader />
        <main className="mx-auto grid w-full max-w-5xl gap-10 px-6 py-16 sm:px-10 sm:py-20 md:grid-cols-[1fr_360px] md:items-start">
          <div className="max-w-xl">
            <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-primary">Protected record</p>
            <h1 className="mt-3 font-display text-4xl font-bold leading-[1] tracking-[-0.03em] sm:text-5xl">
              This record is password protected.
            </h1>
            <p className="mt-4 text-[15px] leading-relaxed text-muted-foreground">
              Enter the password that was shared with this link.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="rounded-lg border border-border bg-card p-5">
            <label
              htmlFor="share-password"
              className="block font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-muted-foreground"
            >
              Password
            </label>
            <div className="relative mt-2">
              <input
                id="share-password"
                type={showPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                autoFocus
                autoComplete="off"
                className="h-11 w-full rounded-md border border-border bg-background px-3 pr-12 text-[15px] text-foreground placeholder:text-muted-foreground/70 transition-colors focus:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40"
              />
              <button
                type="button"
                onClick={() => setShowPw((v) => !v)}
                aria-label={showPw ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 grid w-11 place-items-center text-muted-foreground transition-colors hover:text-foreground"
              >
                {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="mt-4 rounded-md border border-destructive/60 bg-destructive/10 px-3 py-2.5 text-sm text-destructive-foreground"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || !password.trim()}
              className="mt-4 inline-flex h-11 w-full items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? (
                "Checking password"
              ) : (
                <>
                  View account
                  <ArrowRight className="h-4 w-4" aria-hidden />
                </>
              )}
            </button>
          </form>
        </main>
      </div>
    );
  }

  if (!account) return null;

  const subs_active = parseList(account.ms_subscriptions_active);
  const subs_canceled = parseList(account.ms_subscriptions_canceled);
  const subs_commercial = parseList(account.ms_subscriptions_commercial);
  const devices = parseList(account.ms_devices);
  const cards = parseList(account.ms_cards);
  const family = parseList(account.ms_family);
  const hasPersonal = Boolean(
    account.ms_first_name || account.ms_last_name || account.ms_birthday ||
    account.ms_full_name || account.ms_region || account.ms_language,
  );

  const recordSections = [
    { label: "Active subscriptions", items: subs_active },
    { label: "Canceled subscriptions", items: subs_canceled },
    { label: "Commercial subscriptions", items: subs_commercial },
    { label: "Devices", items: devices },
    { label: "Payment cards", items: cards },
    { label: "Family", items: family },
  ];

  return (
    <div className="min-h-screen bg-background text-foreground">
      <ShareHeader />
      <main className="mx-auto w-full max-w-5xl px-6 py-10 sm:px-10 sm:py-14">
        <div className="flex flex-col gap-2 border-b border-border pb-6 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-primary">Shared record</p>
            <h1 className="mt-2 break-all font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl">
              {account.mc_name || account.ms_email || "Account details"}
            </h1>
          </div>
          <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted-foreground">
            Read-only view
          </p>
        </div>

        <section className="mt-10">
          <h2 className="font-mono text-[11px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
            Account
          </h2>
          <div className="mt-3">
            <FieldGrid>
              <Field label="Email" value={account.ms_email || "—"} />
              <Field label="Method" value={account.mc_method || "—"} />
              <Field label="Capes" value={account.mc_capes || "—"} />
              <Field label="Security email" value={account.ms_security_email || "—"} />
              <Field label="Password" value={account.ms_password || "—"} mono />
              <Field label="Recovery code" value={account.ms_recovery_code || "—"} mono />
              <Field label="Auth secret" value={account.ms_auth_secret || "—"} mono />
              <Field label="SSID" value={account.mc_ssid && account.mc_ssid !== "false" ? account.mc_ssid : "—"} mono />
            </FieldGrid>
          </div>
        </section>

        {hasPersonal && (
          <section className="mt-10">
            <h2 className="font-mono text-[11px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
              Personal info
            </h2>
            <div className="mt-3">
              <FieldGrid>
                {account.ms_first_name && <Field label="First name" value={account.ms_first_name} />}
                {account.ms_last_name && <Field label="Last name" value={account.ms_last_name} />}
                {account.ms_full_name && <Field label="Full name" value={account.ms_full_name} />}
                {account.ms_region && <Field label="Region" value={account.ms_region} />}
                {account.ms_birthday && <Field label="Birthday" value={account.ms_birthday} />}
                {account.ms_language && <Field label="Language" value={account.ms_language} />}
              </FieldGrid>
            </div>
          </section>
        )}

        <section className="mt-10">
          <h2 className="font-mono text-[11px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
            Subscriptions and devices
          </h2>
          <div className="mt-3 rounded-lg border border-border bg-card">
            {recordSections.map(({ label, items }) =>
              items ? (
                <AccordionSection key={label} label={label} items={items} />
              ) : (
                <div
                  key={label}
                  className="flex items-center justify-between gap-4 border-b border-border px-4 py-3 last:border-b-0"
                >
                  <span className="font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-muted-foreground">
                    {label}
                  </span>
                  <span className="text-sm text-muted-foreground">None</span>
                </div>
              ),
            )}
          </div>
        </section>

        <div className="mt-10 flex items-center gap-2 border-t border-border pt-5 text-xs text-muted-foreground">
          <X className="h-3.5 w-3.5" aria-hidden />
          <span>Treat this page as sensitive. It contains login credentials and recovery codes.</span>
        </div>
      </main>
    </div>
  );
}
