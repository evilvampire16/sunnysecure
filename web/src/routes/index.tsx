import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useState, type FormEvent } from "react";
import { ArrowRight, Eye, EyeOff, Lock, Loader as Loader2, X } from "lucide-react";
import { AUTH_EVENT } from "@/lib/auth";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Sign in · AutoSecure" },
      { name: "description", content: "Sign in to the AutoSecure dashboard." },
    ],
  }),
  component: LoginPage,
});

const inputClass =
  "h-11 w-full rounded-md border border-border bg-background px-3 text-[15px] text-foreground placeholder:text-muted-foreground/70 transition-colors focus:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40";

const labelClass = "block font-mono text-[11px] font-medium uppercase tracking-[0.14em] text-muted-foreground";

function LoginPage() {
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showTOTPModal, setShowTOTPModal] = useState(false);

  async function doLogin(totp_code?: string) {
    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, totp_code: totp_code || null }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.detail || body?.message || "Sign in failed. Check the username and password.");
      }

      const data = await res.json();

      if (data.require_2fa) {
        setShowTOTPModal(true);
        setTotpCode("");
        setError(null);
        return;
      }

      window.dispatchEvent(new Event(AUTH_EVENT));
      navigate({ to: "/dashboard" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "The request failed. Try again.");
    } finally {
      setLoading(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!username || !password) {
      setError("Enter your username and password.");
      return;
    }
    await doLogin();
  }

  async function handleTOTPSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!totpCode || totpCode.length !== 6) {
      setError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    await doLogin(totpCode);
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto grid min-h-screen max-w-6xl lg:grid-cols-[1.15fr_0.85fr]">
        <section className="flex flex-col justify-between px-6 py-8 sm:px-10 lg:border-r lg:border-border lg:px-12 lg:py-10">
          <header className="flex items-center justify-between gap-4">
            <a href="/" className="flex items-center gap-3">
              <span className="grid h-8 w-8 place-items-center rounded-md border border-border bg-card text-primary">
                <Lock className="h-4 w-4" aria-hidden />
              </span>
              <span className="font-display text-lg font-bold tracking-tight">AutoSecure</span>
            </a>
            <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted-foreground">
              Self-hosted
            </span>
          </header>

          <div className="py-14 sm:py-20 lg:py-0">
            <p className="font-mono text-[11px] uppercase tracking-[0.18em] text-primary">
              Microsoft account recovery
            </p>
            <h1 className="mt-4 max-w-2xl font-display text-5xl font-bold leading-[0.95] tracking-[-0.04em] sm:text-6xl lg:text-7xl">
              Recover accounts from your own server.
            </h1>
            <p className="mt-6 max-w-lg text-base leading-relaxed text-muted-foreground">
              AutoSecure runs the Microsoft recovery flow, receives security email on your domain,
              and writes each result to a local database. No Selenium or Playwright.
            </p>

            <dl className="mt-10 max-w-lg border-t border-border">
              <div className="flex gap-5 border-b border-border py-3">
                <dt className="w-7 shrink-0 font-mono text-xs text-primary">01</dt>
                <dd className="text-sm leading-relaxed text-foreground">
                  Recovery code, password, and authenticator flows.
                </dd>
              </div>
              <div className="flex gap-5 border-b border-border py-3">
                <dt className="w-7 shrink-0 font-mono text-xs text-primary">02</dt>
                <dd className="text-sm leading-relaxed text-foreground">
                  SMTP inbox on port 25 with OTP detection.
                </dd>
              </div>
              <div className="flex gap-5 border-b border-border py-3">
                <dt className="w-7 shrink-0 font-mono text-xs text-primary">03</dt>
                <dd className="text-sm leading-relaxed text-foreground">
                  Discord bot and dashboard on one config file and one database.
                </dd>
              </div>
            </dl>
          </div>

          <footer className="hidden font-mono text-xs text-muted-foreground lg:block">
            Dashboard login is set in config/config.json.
          </footer>
        </section>

        <section className="flex items-start px-6 py-10 sm:px-10 lg:items-center lg:px-12">
          <div className="w-full max-w-sm">
            <div className="flex items-baseline justify-between gap-4 border-b border-border pb-3">
              <h2 className="font-display text-2xl font-semibold tracking-tight">Sign in</h2>
              <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted-foreground">
                Operator
              </span>
            </div>

            <form onSubmit={handleSubmit} className="mt-6 space-y-5" noValidate>
              <div className="space-y-2">
                <label htmlFor="username" className={labelClass}>
                  Username
                </label>
                <input
                  id="username"
                  type="text"
                  autoComplete="username"
                  required
                  maxLength={255}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="dashboard_admin"
                  className={inputClass}
                />
              </div>

              <div className="space-y-2">
                <label htmlFor="password" className={labelClass}>
                  Password
                </label>
                <div className="relative">
                  <input
                    id="password"
                    type={showPw ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    minLength={1}
                    maxLength={128}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password"
                    className={`${inputClass} pr-12`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    className="absolute inset-y-0 right-0 grid w-11 place-items-center text-muted-foreground transition-colors hover:text-foreground"
                    aria-label={showPw ? "Hide password" : "Show password"}
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {error && (
                <div
                  role="alert"
                  className="rounded-md border border-destructive/60 bg-destructive/10 px-3 py-2.5 text-sm text-destructive-foreground"
                >
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Signing in
                  </>
                ) : (
                  <>
                    Sign in
                    <ArrowRight className="h-4 w-4" aria-hidden />
                  </>
                )}
              </button>
            </form>

            <p className="mt-6 text-xs leading-relaxed text-muted-foreground">
              Use the username and password from{" "}
              <code className="font-mono text-foreground">web.credentials</code> in{" "}
              <code className="font-mono text-foreground">config/config.json</code>.
            </p>
          </div>
        </section>
      </div>

      {showTOTPModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 px-4"
          role="presentation"
          onClick={() => setShowTOTPModal(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="totp-title"
            className="w-full max-w-sm rounded-lg border border-border bg-card p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 id="totp-title" className="font-display text-xl font-semibold tracking-tight">
                  Two-factor verification
                </h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Enter the 6-digit code from your authenticator app.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowTOTPModal(false)}
                aria-label="Close two-factor dialog"
                className="-mr-2 -mt-2 grid h-9 w-9 shrink-0 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleTOTPSubmit} className="mt-5 space-y-4">
              <div className="space-y-2">
                <label htmlFor="totp-code" className={labelClass}>
                  Verification code
                </label>
                <input
                  id="totp-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  placeholder="000000"
                  autoFocus
                  className="h-12 w-full rounded-md border border-border bg-background px-3 text-center font-mono text-2xl tracking-[0.4em] text-foreground placeholder:text-muted-foreground/40 focus:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40"
                />
              </div>
              {error && (
                <div
                  role="alert"
                  className="rounded-md border border-destructive/60 bg-destructive/10 px-3 py-2.5 text-sm text-destructive-foreground"
                >
                  {error}
                </div>
              )}
              <button
                type="submit"
                disabled={loading || totpCode.length !== 6}
                className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Verifying
                  </>
                ) : (
                  "Verify code"
                )}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
