import { useState, useContext, useEffect, useRef } from "react";
import { KeyRound, Fingerprint, Layers, FileKey, ShieldCheck, ArrowLeft, Loader2, ChevronRight, Eye, EyeOff, Check } from "lucide-react";
import { toast } from "sonner";
import { NotificationContext, authHeaders } from "./context";

type Method = "recovery" | "finish" | "totp" | "recovery-bulk" | "password" | "password-bulk";

const methods: {
  id: Method;
  title: string;
  description: string;
  icon: typeof KeyRound;
  bulk: boolean;
  needs2FA?: boolean;
}[] = [
  { id: "recovery", title: "Recovery Code", description: "Use your email and recovery code", icon: KeyRound, bulk: false },
  { id: "finish", title: "Finish Existing Secure", description: "Complete securing with current password, security email and recovery code", icon: ShieldCheck, bulk: false },
  { id: "totp", title: "Add Authenticator (TOTP)", description: "Add an authenticator login method to an existing secured account without re-securing it", icon: Fingerprint, bulk: false },
  { id: "password", title: "Password + Secret", description: "Use your email, password and authenticator secret", icon: Fingerprint, bulk: false, needs2FA: true },
  { id: "recovery-bulk", title: "Recovery Code", description: "Secures multiple accounts via recovery code", icon: Layers, bulk: true },
  { id: "password-bulk", title: "Password + Secret", description: "Secure multiple accounts via pwd and secret", icon: FileKey, bulk: true, needs2FA: true },
];

function formatProxyOption(
  line: string,
  labels: Record<string, string>,
  assignments: Record<string, string>,
) {
  const parts = line.split(":");
  const endpoint = parts.length >= 2 ? `${parts[0]}:${parts[1]}` : line;
  const assigned = Object.entries(assignments || {})
    .filter(([, value]) => value === line)
    .map(([email]) => email);
  const tag = (labels[line] || "").trim() || (assigned.length ? assigned.join(", ") : "");
  return tag ? `${tag} — ${endpoint}` : endpoint;
}

function SecureForm({ method, onBack }: { method: (typeof methods)[number]; onBack: () => void }) {
  const { addNotification } = useContext(NotificationContext);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [email, setEmail] = useState("");
  const [secret, setSecret] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [bulk, setBulk] = useState("");
  const [mailMode, setMailMode] = useState<"domain" | "custom">("domain");
  const [customSecurityEmail, setCustomSecurityEmail] = useState("");
  const [passMode, setPassMode] = useState<"random" | "manual">("random");
  const [manualPassword, setManualPassword] = useState("");
  const [showManualPassword, setShowManualPassword] = useState(false);
  const [primaryAlias, setPrimaryAlias] = useState("");
  const [proxyChoice, setProxyChoice] = useState("");
  const [totpAccounts, setTotpAccounts] = useState<{ account_id: string; mc_name?: string; ms_email?: string }[]>([]);
  const [totpAccountId, setTotpAccountId] = useState("");
  const [totpEnableTfa, setTotpEnableTfa] = useState(false);
  const [proxyOptions, setProxyOptions] = useState<string[]>([]);
  const [proxyLabels, setProxyLabels] = useState<Record<string, string>>({});
  const [proxyAssignments, setProxyAssignments] = useState<Record<string, string>>({});
  const [domain, setDomain] = useState("");
  const [flowId, setFlowId] = useState<string | null>(null);
  const [otpRequired, setOtpRequired] = useState(false);
  const [otpEmail, setOtpEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpSubmitting, setOtpSubmitting] = useState(false);
  const [steps, setSteps] = useState<string[]>([]);
  const [currentStep, setCurrentStep] = useState("");
  const [earlyCreds, setEarlyCreds] = useState<{
    security_email?: string;
    password?: string;
    recovery_code?: string;
  } | null>(null);
  const [summary, setSummary] = useState<{
    primary_email?: string | null;
    security_email?: string | null;
    password?: string | null;
    recovery_code?: string | null;
    auth_secret?: string | null;
    mc_name?: string | null;
    mc_method?: string | null;
    mc_gamertag?: string | null;
  } | null>(null);
  const progressListRef = useRef<HTMLOListElement | null>(null);

  useEffect(() => {
    const el = progressListRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [steps.length, currentStep, loading, otpRequired]);
  useEffect(() => {
    if (method.id !== "recovery" && method.id !== "finish" && method.id !== "totp") return;
    fetch("/api/settings/proxy", { headers: authHeaders() })
      .then((res) => (res.ok ? res.json() : null))
      .then((d) => {
        if (d && Array.isArray(d.proxies)) setProxyOptions(d.proxies);
        if (d && d.labels) setProxyLabels(d.labels);
        if (d && d.assignments) setProxyAssignments(d.assignments);
      })
      .catch(() => {});
    fetch("/api/config", { headers: authHeaders() })
      .then((res) => (res.ok ? res.json() : null))
      .then((d) => {
        if (d?.domain) setDomain(d.domain);
      })
      .catch(() => {});
    if (method.id === "totp") {
      fetch("/api/accounts", { headers: authHeaders() })
        .then((res) => (res.ok ? res.json() : null))
        .then((d) => {
          if (Array.isArray(d)) setTotpAccounts(d);
        })
        .catch(() => {});
    }
  }, [method.id]);

  function finish(ok: boolean, message: string, mcName?: string, extraDetail?: string) {
    const selectedAccount = totpAccounts.find((a) => a.account_id === totpAccountId);
    const identifier = method.id === "totp"
      ? (selectedAccount?.ms_email || selectedAccount?.mc_name || "account")
      : method.bulk ? "entries" : email;
    setResult({ ok, message });
    setLoading(false);
    setOtpRequired(false);
    const detail = [mcName ? `Minecraft: ${mcName}` : "", extraDetail || ""].filter(Boolean).join(" · ");
    if (ok) {
      const title = method.id === "totp" ? `Authenticator added for ${identifier}` : `Secured ${identifier}`;
      toast.success(title, {
        description: detail || "Completed successfully",
      });
      addNotification(title, detail || "Completed successfully");
    } else {
      const title = method.id === "totp" ? "Failed to add authenticator" : `Failed to secure ${identifier}`;
      toast.error(title, {
        description: message,
      });
      addNotification(title, message);
    }
  }

  async function pollFlow(id: string) {
    try {
      while (true) {
        const res = await fetch(`/api/secure/recovery-flow/${id}`, { headers: authHeaders() });
        if (!res.ok) {
          const errData = await res.json().catch(() => null);
          finish(false, errData?.detail || "Failed to secure account.");
          return;
        }
        const data = await res.json();
        if (Array.isArray(data.steps)) setSteps(data.steps);
        if (data.step) setCurrentStep(data.step);
        if (data.credentials) setEarlyCreds(data.credentials);
        if (data.status === "otp_required") {
          setOtpEmail(data.email || "");
          setOtpRequired(true);
          setLoading(false);
          return;
        }
        if (data.status === "done") {
          if (data.ok) {
            if (data.summary) setSummary(data.summary);
            const mcName = data.summary?.mc_name || data.mc_name;
            const primary = data.summary?.primary_email;
            finish(
              true,
              method.id === "totp"
                ? `Authenticator added${data.summary?.auth_secret ? " — secret saved to account" : ""}.`
                : `Secured successfully${mcName ? ` — ${mcName}` : ""}.`,
              mcName,
              primary ? `Primary: ${primary}` : undefined,
            );
          } else {
            finish(false, data.detail || "Failed to secure account.");
          }
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 1200));
      }
    } catch (err) {
      finish(false, err instanceof Error ? err.message : "Failed to secure account.");
    }
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (method.id === "recovery" && passMode === "manual" && manualPassword.length < 8) {
      setResult({ ok: false, message: "Password must be at least 8 characters." });
      return;
    }
    if (method.id === "finish" && (!password || !customSecurityEmail || !secret)) {
      setResult({ ok: false, message: "Current password, security email, and recovery code are required." });
      return;
    }
    if (method.id === "totp" && !totpAccountId) {
      setResult({ ok: false, message: "Select a secured account first." });
      return;
    }
    setLoading(true);
    setResult(null);
    setOtpRequired(false);

    if (method.id === "recovery" || method.id === "finish" || method.id === "totp") {
      setSteps(["Starting secure flow…"]);
      setCurrentStep("Starting secure flow…");
      setEarlyCreds(null);
      setSummary(null);
      const body = method.id === "recovery"
        ? {
            email,
            recovery_code: secret,
            proxy: proxyChoice || null,
            security_email: mailMode === "custom" ? customSecurityEmail : null,
            new_password: passMode === "manual" ? manualPassword : null,
            primary_alias: primaryAlias.trim() || null,
          }
        : method.id === "totp"
          ? {
              account_id: totpAccountId,
              enable_tfa: totpEnableTfa,
              proxy: proxyChoice || null,
            }
          : {
            email,
            password,
            security_email: customSecurityEmail,
            recovery_code: secret,
            proxy: proxyChoice || null,
            primary_alias: primaryAlias.trim() || null,
          };
      const endpoint = method.id === "recovery"
        ? "/api/secure/recovery-flow"
        : method.id === "totp"
          ? "/api/secure/totp-flow"
          : "/api/secure/finish-flow";
      try {
        const res = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json", ...authHeaders() },
          body: JSON.stringify(body),
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => null);
          finish(false, errData?.detail || "Failed to secure account.");
          return;
        }
        const data = await res.json();
        setFlowId(data.flow_id);
        await pollFlow(data.flow_id);
      } catch (err) {
        finish(false, err instanceof Error ? err.message : "Failed to secure account.");
      }
      return;
    }

    const body: Record<string, unknown> = {};
    if (method.bulk) {
      body.entries = bulk.split("\n").map(l => l.trim()).filter(Boolean);
    } else {
      body.email = email;
      if (method.id === "password") { body.password = password; body.totp_secret = totp; }
    }

    try {
      const res = await fetch(`/api/secure/${method.id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(body),
      });
      if (res.ok) {
        const data = await res.json();
        const mcName = data.mc_name;
        finish(true, `Secured successfully${mcName ? ` — ${mcName}` : ""}.`, mcName);
      } else {
        const errData = await res.json().catch(() => null);
        finish(false, errData?.detail || errData?.message || "Failed to secure account.");
      }
    } catch (err) {
      finish(false, err instanceof Error ? err.message : "Failed to secure account.");
    }
  }

  async function onSubmitOtp() {
    if (!flowId || !otpCode.trim()) return;
    setOtpSubmitting(true);
    const res = await fetch(`/api/secure/recovery-flow/${flowId}/otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify({ code: otpCode.trim() }),
    });
    if (res.ok) {
      setOtpRequired(false);
      setOtpCode("");
      setOtpSubmitting(false);
      setLoading(true);
      await pollFlow(flowId);
    } else {
      const errData = await res.json().catch(() => null);
      setOtpSubmitting(false);
      toast.error(errData?.detail || "Failed to submit code");
      if (res.status === 409 && flowId) {
        setOtpRequired(false);
        setLoading(true);
        await pollFlow(flowId);
      }
    }
  }

  const runState: "idle" | "running" | "otp" | "success" | "error" = otpRequired
    ? "otp"
    : loading
      ? "running"
      : result
        ? result.ok
          ? "success"
          : "error"
        : steps.length
          ? "success"
          : "idle";
  const runStatusMeta = {
    idle: {
      label: "Idle",
      badge: "border-border bg-background text-muted-foreground",
      dot: "bg-muted-foreground/50",
    },
    running: {
      label: "Running",
      badge: "border-[--primary]/40 bg-[--primary]/10 text-[--primary]",
      dot: "bg-[--primary]",
    },
    otp: {
      label: "Action needed",
      badge: "border-[--primary]/50 bg-[--primary]/15 text-[--primary]",
      dot: "bg-[--primary]",
    },
    success: {
      label: "Complete",
      badge: "border-[--accent]/40 bg-[--accent]/10 text-[--accent]",
      dot: "bg-[--accent]",
    },
    error: {
      label: "Failed",
      badge: "border-destructive/40 bg-destructive/10 text-destructive-foreground",
      dot: "bg-destructive",
    },
  }[runState];
  const progressSteps = steps.length
    ? steps
    : [currentStep || "Starting secure flow…"];
  const activeStepText =
    currentStep || progressSteps[progressSteps.length - 1] || "";

  return (
    <div className="rounded-2xl border border-border bg-card/60 p-6 backdrop-blur">
      <button onClick={onBack} className="inline-flex items-center gap-2 text-sm text-muted-foreground transition hover:text-foreground">
        <ArrowLeft className="h-4 w-4" />
        Back to methods
      </button>

      <div className="mt-4 flex items-center gap-3">
        <div className="grid h-11 w-11 place-items-center rounded-lg bg-gradient-to-br from-[--primary]/20 to-[--accent]/10 text-[--accent]">
          <method.icon className="h-5 w-5" />
        </div>
        <div>
          <h2 className="font-display text-xl font-semibold">{method.title}</h2>
          <p className="text-sm text-muted-foreground">{method.description}</p>
        </div>
      </div>

      <form onSubmit={onSubmit} className="mt-6 space-y-4">
        {method.bulk ? (
          <div className="space-y-2">
            <label className="block text-sm font-medium">
              Entries{" "}
              <span className="text-muted-foreground">
                ({method.id === "recovery-bulk" ? "email:recovery_code" : "email:password:totp_secret"} per line)
              </span>
            </label>
            <textarea
              value={bulk}
              onChange={e => setBulk(e.target.value)}
              rows={8}
              placeholder={method.id === "recovery-bulk" ? "alex@example.com:ABCD-EFGH-IJKL" : "alex@example.com:password123:JBSWY3DPEHPK3PXP"}
              className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              required
            />
          </div>
        ) : (
          <>
            {method.id !== "totp" && (
              <div className="space-y-2">
                <label className="block text-sm font-medium">Email</label>
                <input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
              </div>
            )}
            {method.id === "totp" && (
              <>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Secured Account</label>
                  <select
                    value={totpAccountId}
                    onChange={e => {
                      const id = e.target.value;
                      setTotpAccountId(id);
                      const acct = totpAccounts.find((a) => a.account_id === id);
                      if (acct?.mc_name) {
                        const match = Object.entries(proxyLabels).find(
                          ([, label]) => (label || "").trim().toLowerCase() === acct.mc_name!.trim().toLowerCase(),
                        );
                        if (match) setProxyChoice(match[0]);
                      }
                    }}
                    className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                    required
                  >
                    <option value="">Select a secured account…</option>
                    {totpAccounts.map((a) => (
                      <option key={a.account_id} value={a.account_id}>
                        {(a.mc_name || "—") + " — " + (a.ms_email || a.account_id)}
                      </option>
                    ))}
                  </select>
                  <p className="text-xs text-muted-foreground">
                    Uses the stored email, password, and security email. Microsoft will send a login OTP; enter it below when prompted.
                  </p>
                </div>
                <label className="flex items-start gap-2 rounded-lg border border-border bg-background/40 px-4 py-3 text-sm">
                  <input
                    type="checkbox"
                    checked={totpEnableTfa}
                    onChange={e => setTotpEnableTfa(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    Also enable the 2FA requirement
                    <span className="block text-xs text-muted-foreground">
                      Leave off to only add the authenticator as a login method.
                    </span>
                  </span>
                </label>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Proxy</label>
                  <select
                    value={proxyChoice}
                    onChange={e => setProxyChoice(e.target.value)}
                    className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                  >
                    <option value="">Auto (assigned to email / proxy pool)</option>
                    {proxyOptions.map((line, i) => (
                      <option key={i} value={line}>{formatProxyOption(line, proxyLabels, proxyAssignments)}</option>
                    ))}
                  </select>
                </div>
              </>
            )}
            {method.id === "recovery" && (
              <>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Recovery Code</label>
                  <input type="text" value={secret} onChange={e => setSecret(e.target.value)} placeholder="ABCD-EFGH-IJKL-MNOP" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
                </div>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-2">
                    <label className="block text-sm font-medium">New Security Email</label>
                    <select
                      value={mailMode}
                      onChange={e => setMailMode(e.target.value as "domain" | "custom")}
                      className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                    >
                      <option value="domain">Auto-generate @{domain || "domain"}</option>
                      <option value="custom">Use my own email</option>
                    </select>
                    {mailMode === "custom" && (
                      <input
                        type="email"
                        value={customSecurityEmail}
                        onChange={e => setCustomSecurityEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                    )}
                  </div>
                  <div className="space-y-2">
                    <label className="block text-sm font-medium">New Password</label>
                    <select
                      value={passMode}
                      onChange={e => setPassMode(e.target.value as "random" | "manual")}
                      className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                    >
                      <option value="random">Generate random password</option>
                      <option value="manual">Enter password manually</option>
                    </select>
                    {passMode === "manual" && (
                      <div className="relative">
                        <input
                          type={showManualPassword ? "text" : "password"}
                          value={manualPassword}
                          onChange={e => setManualPassword(e.target.value)}
                          placeholder="Minimum 8 characters"
                          minLength={8}
                          className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 pr-11 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                          required
                        />
                        <button
                          type="button"
                          onClick={() => setShowManualPassword(v => !v)}
                          aria-label={showManualPassword ? "Hide password" : "Show password"}
                          className="absolute right-2 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-md text-muted-foreground transition hover:bg-card hover:text-foreground"
                        >
                          {showManualPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                    )}
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">
                    New Primary Alias <span className="text-muted-foreground">(optional — @outlook.com)</span>
                  </label>
                  <div className="flex overflow-hidden rounded-lg border border-border bg-background/60 transition focus-within:border-[--primary] focus-within:ring-2 focus-within:ring-[--primary]/30">
                    <input
                      type="text"
                      value={primaryAlias}
                      onChange={e => setPrimaryAlias(e.target.value.replace(/@outlook\.com$/i, ""))}
                      placeholder="gusbus1235.killerlando995"
                      className="min-w-0 flex-1 bg-transparent px-4 py-2.5 font-mono text-sm outline-none"
                    />
                    <span className="flex items-center border-l border-border bg-background/40 px-3 font-mono text-xs text-muted-foreground">@outlook.com</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Leave blank to auto-generate a `sunny...@outlook.com` primary. Use e.g. `minecraftIGN.securityEmailLocalPart`.
                  </p>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Proxy</label>
                  <select
                    value={proxyChoice}
                    onChange={e => setProxyChoice(e.target.value)}
                    className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                  >
                    <option value="">Auto (assigned to email / proxy pool)</option>
                    {proxyOptions.map((line, i) => (
                      <option key={i} value={line}>{formatProxyOption(line, proxyLabels, proxyAssignments)}</option>
                    ))}
                  </select>
                  {mailMode === "custom" && (
                    <p className="text-xs text-muted-foreground">
                      Microsoft will send verification codes to your custom security email. You will be prompted here to enter each code.
                    </p>
                  )}
                </div>
              </>
            )}
            {method.id === "password" && (
              <>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Password</label>
                  <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="123456" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Authenticator Secret (TOTP)</label>
                  <input type="text" value={totp} onChange={e => setTotp(e.target.value)} placeholder="JBSWY3DPEHPK3PXP" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
                </div>
              </>
            )}
            {method.id === "finish" && (
              <>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Security Email (current)</label>
                  <input type="email" value={customSecurityEmail} onChange={e => setCustomSecurityEmail(e.target.value)} placeholder="you@example.com" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
                  <p className="text-xs text-muted-foreground">Microsoft will send login OTPs here; you will be prompted to enter them.</p>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Current Password</label>
                  <div className="relative">
                    <input
                      type={showManualPassword ? "text" : "password"}
                      value={password}
                      onChange={e => setPassword(e.target.value)}
                      placeholder="Current Microsoft password"
                      className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 pr-11 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowManualPassword(v => !v)}
                      aria-label={showManualPassword ? "Hide password" : "Show password"}
                      className="absolute right-2 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-md text-muted-foreground transition hover:bg-card hover:text-foreground"
                    >
                      {showManualPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Current Recovery Code</label>
                  <input type="text" value={secret} onChange={e => setSecret(e.target.value)} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30" required />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">
                    New Primary Alias <span className="text-muted-foreground">(optional — @outlook.com)</span>
                  </label>
                  <div className="flex overflow-hidden rounded-lg border border-border bg-background/60 transition focus-within:border-[--primary] focus-within:ring-2 focus-within:ring-[--primary]/30">
                    <input
                      type="text"
                      value={primaryAlias}
                      onChange={e => setPrimaryAlias(e.target.value.replace(/@outlook\.com$/i, ""))}
                      placeholder="gusbus1235.killerlando995"
                      className="min-w-0 flex-1 bg-transparent px-4 py-2.5 font-mono text-sm outline-none"
                    />
                    <span className="flex items-center border-l border-border bg-background/40 px-3 font-mono text-xs text-muted-foreground">@outlook.com</span>
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Proxy</label>
                  <select
                    value={proxyChoice}
                    onChange={e => setProxyChoice(e.target.value)}
                    className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                  >
                    <option value="">Auto (assigned to email / proxy pool)</option>
                    {proxyOptions.map((line, i) => (
                      <option key={i} value={line}>{formatProxyOption(line, proxyLabels, proxyAssignments)}</option>
                    ))}
                  </select>
                </div>
              </>
            )}
          </>
        )}

        {result && (
          <div className={`rounded-lg border px-4 py-3 text-sm ${result.ok ? "border-[--accent]/40 bg-[--accent]/10 text-[--accent]" : "border-destructive/40 bg-destructive/10 text-destructive-foreground"}`}>
            {result.message}
          </div>
        )}

        <div className="flex justify-end gap-3 pt-2">
          <button type="button" onClick={onBack} className="rounded-lg border border-border bg-background/60 px-5 py-2.5 text-sm font-medium transition hover:bg-card">Cancel</button>
          <button type="submit" disabled={loading || otpRequired} className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-[--primary] to-[--accent] px-5 py-2.5 text-sm font-semibold text-primary-foreground shadow-[var(--shadow-glow)] transition hover:opacity-95 disabled:opacity-60">
            <ShieldCheck className="h-4 w-4" />
            {method.id === "totp" ? "Add Authenticator" : "Secure"}
          </button>
        </div>
      </form>

      {(loading || otpRequired || steps.length > 0) && (
        <section className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
          <div className="flex items-center justify-between gap-2 border-b border-border/60 px-4 py-3">
            <div className="flex items-center gap-2">
              <span className="grid h-7 w-7 place-items-center rounded-md border border-border bg-background text-primary">
                {loading || otpRequired ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Activity className="h-3.5 w-3.5" />
                )}
              </span>
              <h3 className="font-display text-sm font-semibold tracking-tight">
                Run status
              </h3>
            </div>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-[0.08em] ${runStatusMeta.badge}`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${runStatusMeta.dot} ${
                  runState === "running" || runState === "otp"
                    ? "animate-pulse"
                    : ""
                }`}
              />
              {runStatusMeta.label}
            </span>
          </div>
          <div className="space-y-3 px-4 py-4">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="min-w-0 truncate text-[13px] font-medium text-foreground">
                  {activeStepText}
                </span>
                <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">
                  {steps.length
                    ? `${steps.length} step${steps.length === 1 ? "" : "s"}`
                    : "In progress"}
                </span>
              </div>
              <div className="h-1 overflow-hidden rounded-full bg-muted">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    runState === "error"
                      ? "w-full bg-destructive"
                      : runState === "success"
                        ? "w-full bg-[--accent]"
                        : "w-2/3 animate-pulse bg-[--primary]"
                  }`}
                />
              </div>
            </div>
            <ol
              ref={progressListRef}
              className="max-h-[21rem] space-y-0 overflow-y-auto pr-1 text-sm [scrollbar-width:thin]"
            >
              {progressSteps.map((stepText, i, arr) => {
                const last = i === arr.length - 1;
                const active = last && (loading || otpRequired);
                const failed = last && runState === "error";
                return (
                  <li
                    key={`${i}-${stepText}`}
                    className="relative flex gap-2.5 pb-3 last:pb-0"
                  >
                    {!last && (
                      <span
                        aria-hidden
                        className="absolute left-[8px] top-[18px] h-[calc(100%-10px)] w-px bg-border"
                      />
                    )}
                    <span
                      className={`relative z-10 mt-0.5 grid h-[17px] w-[17px] shrink-0 place-items-center rounded-full border ${
                        active
                          ? "border-[--primary]/50 bg-[--primary]/10 text-[--primary]"
                          : failed
                            ? "border-destructive/50 bg-destructive/10 text-destructive-foreground"
                            : "border-[--accent]/40 bg-[--accent]/10 text-[--accent]"
                      }`}
                    >
                      {active ? (
                        <Loader2 className="h-2.5 w-2.5 animate-spin" />
                      ) : failed ? (
                        <CircleX className="h-2.5 w-2.5" />
                      ) : (
                        <Check className="h-2.5 w-2.5" />
                      )}
                    </span>
                    <span
                      className={`min-w-0 break-words text-[13px] leading-5 ${
                        active
                          ? "font-medium text-foreground"
                          : failed
                            ? "text-destructive-foreground"
                            : "text-muted-foreground"
                      }`}
                    >
                      {stepText}
                    </span>
                  </li>
                );
              })}
            </ol>
          </div>
          {otpRequired && (
            <div className="space-y-2.5 border-t border-border/60 bg-[--primary]/5 px-4 py-3">
              <p className="flex items-center gap-2 text-xs font-semibold text-[--primary]">
                <KeyRound className="h-3.5 w-3.5" />
                Enter verification code
              </p>
              <p className="text-[11px] leading-4 text-muted-foreground">
                Sent to{" "}
                <span className="break-all font-mono text-foreground">{otpEmail}</span>
              </p>
              <input
                type="text"
                value={otpCode}
                autoFocus
                onChange={(e) => setOtpCode(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    onSubmitOtp();
                  }
                }}
                placeholder="12345678"
                className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              />
              <button
                type="button"
                onClick={onSubmitOtp}
                disabled={otpSubmitting || !otpCode.trim()}
                className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-md bg-primary px-3 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-60"
              >
                {otpSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                Submit code
              </button>
            </div>
          )}
        </section>
      )}

      {earlyCreds && !summary && (
        <div className="mt-5 space-y-2 rounded-xl border border-[--accent]/40 bg-[--accent]/10 p-4">
          <p className="text-sm font-medium">Credentials ready — save these now (securing continues…)</p>
          <div className="space-y-1 break-all font-mono text-xs">
            <div><span className="text-muted-foreground">Security Email: </span>{earlyCreds.security_email || "—"}</div>
            <div><span className="text-muted-foreground">Password: </span>{earlyCreds.password || "—"}</div>
            <div><span className="text-muted-foreground">Recovery Code: </span>{earlyCreds.recovery_code || "—"}</div>
          </div>
        </div>
      )}

      {summary && (
        <div className="mt-5 space-y-3 rounded-xl border border-[--accent]/40 bg-[--accent]/10 p-4">
          <div>
            <p className="text-sm font-medium">
              {method.id === "totp" ? "Authenticator added — account summary" : "Secure complete — final account summary"}
            </p>
            <p className="text-xs text-muted-foreground">
              {method.id === "totp"
                ? "Save the authenticator secret; nothing else was changed."
                : "Save these credentials; the account is ready."}
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {[
              ["Primary Email", summary.primary_email],
              ["Security Email", summary.security_email],
              ["Password", summary.password],
              ["Recovery Code", summary.recovery_code],
              ["Minecraft", summary.mc_name ? `${summary.mc_name}${summary.mc_method ? ` (${summary.mc_method})` : ""}` : null],
              ...(summary.auth_secret && !["Disabled", "Failed", "Unknown"].includes(summary.auth_secret)
                ? [["Authenticator Secret", summary.auth_secret]]
                : []),
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-lg border border-border/60 bg-background/40 px-3 py-2">
                <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">{label}</div>
                <div className="mt-0.5 break-all font-mono text-xs text-foreground">{value || "—"}</div>
              </div>
            ))}
          </div>
        </div>
      )}

    </div>
  );
}

function AccountCheckCard() {
  const [email, setEmail] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [proxyChoice, setProxyChoice] = useState("");
  const [proxyOptions, setProxyOptions] = useState<string[]>([]);
  const [proxyLabels, setProxyLabels] = useState<Record<string, string>>({});
  const [proxyAssignments, setProxyAssignments] = useState<Record<string, string>>({});
  const [result, setResult] = useState<{
    locked: boolean;
    lock_status: string;
    lock_reason: string | null;
    recovery_code_status: string;
    recovery_code_reason: string | null;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/settings/proxy", { headers: authHeaders() })
      .then((res) => (res.ok ? res.json() : null))
      .then((d) => {
        if (d && Array.isArray(d.proxies)) setProxyOptions(d.proxies);
        if (d && d.labels) setProxyLabels(d.labels);
        if (d && d.assignments) setProxyAssignments(d.assignments);
      })
      .catch(() => {});
  }, []);

  async function onCheck(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setResult(null);
    setError(null);
    try {
      const res = await fetch("/api/secure/check", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ email, recovery_code: recoveryCode, proxy: proxyChoice || null }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setError(data?.detail || "Check failed.");
      } else {
        setResult(data);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Check failed.");
    }
    setLoading(false);
  }

  return (
    <div className="rounded-2xl border border-border bg-card/60 p-6 backdrop-blur">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-lg bg-gradient-to-br from-[--primary]/20 to-[--accent]/10 text-[--accent]">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <h2 className="font-display text-lg font-semibold">Read-Only Account Check</h2>
          <p className="text-sm text-muted-foreground">
            Checks Microsoft lock status and validates the recovery code without changing anything.
          </p>
        </div>
      </div>

      <form onSubmit={onCheck} className="mt-5 space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2">
            <label className="block text-sm font-medium">Email</label>
            <input
              type="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="account@outlook.com"
              className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              required
            />
          </div>
          <div className="space-y-2">
            <label className="block text-sm font-medium">Recovery Code</label>
            <input
              type="text"
              value={recoveryCode}
              onChange={e => setRecoveryCode(e.target.value)}
              placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
              className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              required
            />
          </div>
        </div>
        <div className="grid gap-4 sm:grid-cols-[1fr_auto] sm:items-end">
          <div className="space-y-2">
            <label className="block text-sm font-medium">Proxy</label>
            <select
              value={proxyChoice}
              onChange={e => setProxyChoice(e.target.value)}
              className="w-full rounded-lg border border-border bg-background/60 px-4 py-2.5 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
            >
              <option value="">Auto (assigned to email / proxy pool)</option>
              {proxyOptions.map((line, i) => (
                <option key={i} value={line}>{formatProxyOption(line, proxyLabels, proxyAssignments)}</option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex h-[42px] items-center justify-center gap-2 rounded-lg border border-border bg-background/60 px-5 text-sm font-medium transition hover:bg-card disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            {loading ? "Checking…" : "Check"}
          </button>
        </div>
      </form>

      {error && (
        <div className="mt-4 rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive-foreground">
          {error}
        </div>
      )}

      {result && (
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div className={`rounded-lg border px-4 py-3 text-sm ${result.locked ? "border-destructive/40 bg-destructive/10" : result.lock_status === "clear" ? "border-[--accent]/40 bg-[--accent]/10" : "border-border bg-background/40"}`}>
            <p className="font-medium">
              Lock check: {result.locked ? "Locked" : result.lock_status === "clear" ? "Not locked" : "Unknown"}
            </p>
            {result.lock_reason && <p className="mt-1 text-xs text-muted-foreground">{result.lock_reason}</p>}
            {result.lock_status === "unknown" && <p className="mt-1 text-xs text-muted-foreground">Lock-check API was unavailable; result is inconclusive.</p>}
          </div>
          <div className={`rounded-lg border px-4 py-3 text-sm ${result.recovery_code_status === "ok" ? "border-[--accent]/40 bg-[--accent]/10" : result.recovery_code_status === "bad" ? "border-destructive/40 bg-destructive/10" : "border-border bg-background/40"}`}>
            <p className="font-medium">
              Recovery code: {result.recovery_code_status === "ok" ? "Valid" : result.recovery_code_status === "bad" ? "Invalid" : "Inconclusive"}
            </p>
            {result.recovery_code_reason && <p className="mt-1 text-xs text-muted-foreground">{result.recovery_code_reason}</p>}
          </div>
        </div>
      )}
    </div>
  );
}

export function Secure() {
  const [selected, setSelected] = useState<Method | null>(null);
  const current = methods.find((m) => m.id === selected);

  return (
    <div className="flex flex-1 flex-col space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">Secure Accounts</h1>
        <p className="mt-1 text-sm text-muted-foreground">Choose how you want to authenticate and secure your accounts.</p>
      </div>

      {!current ? (
        <>
          <div className="grid min-h-0 gap-4 grid-cols-1 sm:grid-cols-[1fr_1fr] content-start">
          {methods.map((m, i) => (
            <button
              key={m.id}
              onClick={() => setSelected(m.id)}
              className="animate-in fade-in slide-in-from-bottom-3 duration-400 group grid w-full grid-rows-[auto_1fr_auto] rounded-2xl border border-border bg-card/60 backdrop-blur text-left transition hover:border-[--accent]/50 hover:bg-card/80"
              style={{ animationDelay: `${i * 60}ms` }}
            >
              <div className="px-6 pt-6 pb-4">
                <div className="grid h-12 w-12 place-items-center rounded-xl bg-gradient-to-br from-[--primary]/20 to-[--accent]/10 text-[--accent]">
                  <m.icon className="h-6 w-6" />
                </div>
              </div>
              <div className="flex flex-col gap-1.5 px-6 pb-4">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-display text-lg font-semibold">{m.title}</p>
                  {m.needs2FA && (
                    <span className="rounded-full bg-[--primary]/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[--primary]">Needs 2FA</span>
                  )}
                  {m.bulk && (
                    <span className="rounded-full bg-[--accent]/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[--accent]">Bulk</span>
                  )}
                </div>
                <p className="text-sm text-muted-foreground">{m.description}</p>
              </div>
              <div className="flex w-full items-center justify-between border-t border-border/40 px-6 min-h-14">
                <span className="text-xs text-muted-foreground/60">Select method</span>
                <ChevronRight className="h-4 w-4 text-muted-foreground transition group-hover:translate-x-0.5 group-hover:text-[--accent]" />
              </div>
            </button>
          ))}
          </div>
          <AccountCheckCard />
        </>
      ) : (
        <SecureForm method={current} onBack={() => setSelected(null)} />
      )}
    </div>
  );
}
