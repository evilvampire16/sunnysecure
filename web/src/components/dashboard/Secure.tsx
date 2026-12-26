import { useState, useContext, useEffect, useRef, type ReactNode, type CSSProperties } from "react";
import {
  KeyRound,
  Fingerprint,
  Layers,
  FileKey,
  ShieldCheck,
  ArrowLeft,
  Loader2,
  ChevronRight,
  Eye,
  EyeOff,
  Check,
  Plus,
  X,
  Activity,
  Users,
  ClipboardCheck,
  CircleCheck,
  CircleX,
  Network,
  Lock,
} from "lucide-react";
import { toast } from "sonner";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { NotificationContext, authHeaders, useActiveFlow, type ActiveFlow } from "./context";
import {
  notifyOtpPrompt,
  notifySecureResult,
  requestOtpNotificationPermission,
} from "@/lib/otpAlert";
import { SimpleSelect } from "@/components/ui/select";

type Method =
  | "recovery"
  | "finish"
  | "totp"
  | "recovery-bulk"
  | "password"
  | "password-bulk";

const methods: {
  id: Method;
  title: string;
  description: string;
  icon: typeof KeyRound;
  bulk: boolean;
  needs2FA?: boolean;
}[] = [
  {
    id: "recovery",
    title: "Recovery code",
    description: "Use an email address and recovery code.",
    icon: KeyRound,
    bulk: false,
  },
  {
    id: "finish",
    title: "Finish existing secure",
    description:
      "Complete securing with the current password, security email, and recovery code.",
    icon: ShieldCheck,
    bulk: false,
  },
  {
    id: "totp",
    title: "Add authenticator (TOTP)",
    description:
      "Add an authenticator login method to an existing secured account without re-securing it.",
    icon: Fingerprint,
    bulk: false,
  },
  {
    id: "password",
    title: "Password and secret",
    description: "Use an email, password, and authenticator secret.",
    icon: Fingerprint,
    bulk: false,
    needs2FA: true,
  },
  {
    id: "recovery-bulk",
    title: "Recovery codes (bulk)",
    description: "Secure multiple accounts from email:recovery-code lines.",
    icon: Layers,
    bulk: true,
  },
  {
    id: "password-bulk",
    title: "Passwords and secrets (bulk)",
    description: "Secure multiple accounts from email:password:secret lines.",
    icon: FileKey,
    bulk: true,
    needs2FA: true,
  },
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
  const tag =
    (labels[line] || "").trim() || (assigned.length ? assigned.join(", ") : "");
  return tag ? `${tag} — ${endpoint}` : endpoint;
}

type ProxyPoolSettings = {
  enabled: boolean;
  rotate_ssid: boolean;
  scheme: string;
  proxies: string[];
  assignments: Record<string, string>;
  labels: Record<string, string>;
};

const VALID_PROXY_SCHEMES = new Set(["http", "https", "socks5", "socks5h"]);

function normalizeProxyInput(
  raw: string,
): { line: string; scheme?: string } | { error: string } {
  const input = raw.trim();
  if (!input) return { error: "Enter a proxy." };
  const schemeMatch = input.match(/^(https?|socks5h?):\/\//i);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : undefined;
  let rest = schemeMatch ? input.slice(schemeMatch[0].length) : input;
  rest = rest.replace(/\/+$/, "");

  let host = "";
  let port = "";
  let user = "";
  let password = "";
  const setHostPort = (value: string) => {
    const idx = value.lastIndexOf(":");
    if (idx <= 0) return false;
    host = value.slice(0, idx);
    port = value.slice(idx + 1);
    return !!host && /^\d+$/.test(port);
  };

  if (rest.includes("@")) {
    const at = rest.lastIndexOf("@");
    const creds = rest.slice(0, at);
    const hostPort = rest.slice(at + 1);
    const colon = creds.indexOf(":");
    if (colon <= 0) return { error: "Use user:pass@host:port." };
    user = creds.slice(0, colon);
    password = creds.slice(colon + 1);
    if (!setHostPort(hostPort)) return { error: "Invalid host:port in proxy." };
  } else {
    const parts = rest.split(":", 4);
    if (parts.length === 4 && /^\d+$/.test(parts[1])) {
      [host, port, user, password] = parts;
    } else if (parts.length === 4 && /^\d+$/.test(parts[3])) {
      [user, password, host, port] = parts;
    } else {
      return {
        error:
          "Use host:port:user:pass, user:pass@host:port, or scheme://user:pass@host:port.",
      };
    }
  }

  if (!host || !/^\d+$/.test(port) || !user || !password) {
    return {
      error:
        "Use host:port:user:pass, user:pass@host:port, or scheme://user:pass@host:port.",
    };
  }
  return { line: `${host}:${port}:${user}:${password}`, scheme };
}

function AddProxyDialog({
  onClose,
  onAdded,
}: {
  onClose: () => void;
  onAdded: (line: string, settings: ProxyPoolSettings) => void;
}) {
  const [line, setLine] = useState("");
  const [label, setLabel] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const parsed = normalizeProxyInput(line);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    const nextLine = parsed.line;
    setSaving(true);
    try {
      const res = await fetch("/api/settings/proxy", {
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error("Could not load proxy settings.");
      const current: ProxyPoolSettings = await res.json();
      const proxies = Array.isArray(current.proxies) ? current.proxies : [];
      if (proxies.includes(nextLine)) {
        throw new Error("That proxy is already in the pool.");
      }
      const nextProxies = [...proxies, nextLine];
      const nextLabels = { ...(current.labels || {}) };
      const cleanLabel = label.trim().slice(0, 60);
      if (cleanLabel) nextLabels[nextLine] = cleanLabel;
      const nextScheme =
        parsed.scheme && VALID_PROXY_SCHEMES.has(parsed.scheme)
          ? parsed.scheme
          : current.scheme || "http";
      const body = {
        enabled: !!current.enabled,
        rotate_ssid: current.rotate_ssid !== false,
        scheme: nextScheme,
        proxies: nextProxies,
        assignments: current.assignments || {},
        labels: nextLabels,
      };
      const saveRes = await fetch("/api/settings/proxy", {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(body),
      });
      const saved = await saveRes.json().catch(() => null);
      if (!saveRes.ok) {
        throw new Error(saved?.detail || "Failed to save proxy.");
      }
      const updated: ProxyPoolSettings = {
        enabled: !!saved?.enabled,
        rotate_ssid: saved?.rotate_ssid !== false,
        scheme: saved?.scheme || body.scheme,
        proxies: Array.isArray(saved?.proxies) ? saved.proxies : nextProxies,
        assignments: saved?.assignments || body.assignments,
        labels: saved?.labels || nextLabels,
      };
      toast.success(
        parsed.scheme && parsed.scheme !== (current.scheme || "http")
          ? `Proxy added; pool scheme set to ${parsed.scheme}`
          : "Proxy added to the pool",
      );
      onAdded(nextLine, updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add proxy.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-[120] flex items-center justify-center bg-black/75 px-4"
      role="presentation"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="add-proxy-title"
        className="w-full max-w-md rounded-lg border border-border bg-card p-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2
              id="add-proxy-title"
              className="flex items-center gap-2 font-display text-lg font-semibold"
            >
              <Network className="h-4 w-4 text-primary" />
              Add proxy
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Saves to the proxy pool and selects it for this run. Accepts
              host:port:user:pass, user:pass@host:port, or
              scheme://user:pass@host:port.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close add proxy"
            className="-mr-2 -mt-2 grid h-9 w-9 shrink-0 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <form onSubmit={submit} className="mt-5 space-y-4">
          <div className="space-y-2">
            <label
              htmlFor="new-proxy-line"
              className="block text-sm font-medium"
            >
              Proxy line
            </label>
            <input
              id="new-proxy-line"
              type="text"
              value={line}
              onChange={(e) => setLine(e.target.value)}
              placeholder="host:port:user:pass or user:pass@host:port"
              autoFocus
              className="h-10 w-full rounded-md border border-border bg-background px-3 font-mono text-sm text-foreground outline-none transition-colors placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-primary/30"
              required
            />
          </div>
          <div className="space-y-2">
            <label
              htmlFor="new-proxy-label"
              className="block text-sm font-medium"
            >
              Label <span className="text-muted-foreground">(optional)</span>
            </label>
            <input
              id="new-proxy-label"
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. account@outlook.com or seller"
              maxLength={60}
              className="h-10 w-full rounded-md border border-border bg-background px-3 text-sm text-foreground outline-none transition-colors placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-primary/30"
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
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex h-10 items-center justify-center rounded-md border border-border bg-background px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/40"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving || !line.trim()}
              className="inline-flex h-10 items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-60"
            >
              {saving ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Plus className="h-4 w-4" />
              )}
              {saving ? "Saving" : "Save proxy"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

type ProxyHealthResult = {
  line?: string;
  ok: boolean;
  status?: number | null;
  detail?: string;
  latency_ms?: number | null;
};

function ProxySelectWithHealth({
  value,
  onValueChange,
  options,
  proxies,
  assignments,
  email,
  onAddProxy,
  children,
}: {
  value: string;
  onValueChange: (value: string) => void;
  options: { value: string; label: string }[];
  proxies: string[];
  assignments: Record<string, string>;
  email: string;
  onAddProxy: () => void;
  children?: ReactNode;
}) {
  const [testing, setTesting] = useState(false);
  const [testState, setTestState] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const assigned = email
    ? assignments[email.trim().toLowerCase()] || ""
    : "";
  const targetLines = value ? [value] : assigned ? [assigned] : proxies;
  const targetKey = targetLines.join("\n");

  useEffect(() => {
    setTestState(null);
  }, [targetKey]);

  async function testProxy() {
    if (targetLines.length === 0) {
      setTestState({
        ok: false,
        message: "No proxy configured — add one first.",
      });
      return;
    }
    setTesting(true);
    setTestState(null);
    try {
      const res = await fetch("/api/settings/proxy/test", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ proxies: targetLines, timeout: 10 }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setTestState({
          ok: false,
          message: data?.detail || "Proxy test failed.",
        });
        return;
      }
      const results: ProxyHealthResult[] = data?.results || [];
      const okCount = results.filter((r) => r.ok).length;
      if (results.length === 1) {
        const result = results[0];
        const host = (result.line || "").split(":")[0] || "proxy";
        setTestState({
          ok: !!result.ok,
          message: result.ok
            ? `Microsoft login reachable via ${host}${
                result.latency_ms ? ` · ${result.latency_ms}ms` : ""
              }`
            : result.detail || `Proxy failed via ${host}`,
        });
      } else {
        const failed = results.find((r) => !r.ok);
        setTestState({
          ok: okCount === results.length && results.length > 0,
          message:
            okCount === results.length
              ? `All ${results.length} proxies reach Microsoft login`
              : `${results.length - okCount} of ${results.length} proxies failed${
                  failed?.detail ? ` — ${failed.detail}` : ""
                }`,
        });
      }
    } catch {
      setTestState({ ok: false, message: "Proxy test request failed." });
    } finally {
      setTesting(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <label className="block text-sm font-medium">Proxy</label>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={testProxy}
            disabled={testing}
            title="Check proxy connection to Microsoft login (login.live.com)"
            className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground disabled:opacity-60"
          >
            {testing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Activity className="h-3.5 w-3.5" />
            )}
            {testing ? "Testing…" : "Test proxy"}
          </button>
          <button
            type="button"
            onClick={onAddProxy}
            className="inline-flex items-center gap-1 text-xs font-medium text-primary transition-colors hover:text-foreground"
          >
            <Plus className="h-3.5 w-3.5" />
            Add proxy
          </button>
        </div>
      </div>
      <SimpleSelect
        value={value}
        onValueChange={onValueChange}
        title="Proxy"
        className="font-mono text-xs"
        options={options}
      />
      {testState && (
        <p
          className={`flex items-start gap-1.5 text-xs ${
            testState.ok ? "text-[--accent]" : "text-destructive-foreground"
          }`}
        >
          {testState.ok ? (
            <CircleCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          ) : (
            <CircleX className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          )}
          <span>{testState.message}</span>
        </p>
      )}
      {children}
    </div>
  );
}

function SecureForm({
  method,
  onBack,
}: {
  method: (typeof methods)[number];
  onBack: () => void;
}) {
  const { addNotification } = useContext(NotificationContext);
  const { activeFlow, setActiveFlow, updateActiveFlow, clearActiveFlow } =
    useActiveFlow();
  const mountedRef = useRef(true);
  const lastPolledRef = useRef<string | null>(null);
  const stoppedFlowRef = useRef<string | null>(null);
  const otpAlertedRef = useRef<string | null>(null);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(
    null,
  );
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
  const [totpAccounts, setTotpAccounts] = useState<
    { account_id: string; mc_name?: string; ms_email?: string }[]
  >([]);
  const [totpAccountId, setTotpAccountId] = useState("");
  const [totpEnableTfa, setTotpEnableTfa] = useState(false);
  const [proxyOptions, setProxyOptions] = useState<string[]>([]);
  const [proxyLabels, setProxyLabels] = useState<Record<string, string>>({});
  const [proxyAssignments, setProxyAssignments] = useState<
    Record<string, string>
  >({});
  const [showAddProxy, setShowAddProxy] = useState(false);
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
    auth_secret?: string | null;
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
    if (
      method.id !== "recovery" &&
      method.id !== "finish" &&
      method.id !== "totp"
    )
      return;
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

  function finish(
    ok: boolean,
    message: string,
    mcName?: string,
    extraDetail?: string,
  ) {
    const selectedAccount = totpAccounts.find(
      (a) => a.account_id === totpAccountId,
    );
    const identifier =
      method.id === "totp"
        ? selectedAccount?.ms_email || selectedAccount?.mc_name || "account"
        : method.bulk
          ? "entries"
          : email;
    setResult({ ok, message });
    setLoading(false);
    setOtpRequired(false);
    const detail = [mcName ? `Minecraft: ${mcName}` : "", extraDetail || ""]
      .filter(Boolean)
      .join(" · ");
    if (!mountedRef.current) return;
    clearActiveFlow();
    if (ok) {
      const title =
        method.id === "totp"
          ? `Authenticator added for ${identifier}`
          : `Secured ${identifier}`;
      toast.success(title, {
        description: detail || "Completed successfully",
      });
      addNotification(title, detail || "Completed successfully");
      notifySecureResult(true, title, detail || "Completed successfully");
    } else if (message.toLowerCase().startsWith("cancelled")) {
      toast("Secure cancelled", { description: message });
      addNotification("Secure cancelled", message);
    } else {
      const title =
        method.id === "totp"
          ? "Failed to add authenticator"
          : `Failed to secure ${identifier}`;
      toast.error(title, {
        description: message,
      });
      addNotification(title, message);
      notifySecureResult(false, title, message);
    }
  }

  async function pollFlow(id: string) {
    while (true) {
      if (!mountedRef.current || stoppedFlowRef.current === id) return;
      let res: Response;
      try {
        res = await fetch(`/api/secure/recovery-flow/${id}`, {
          headers: authHeaders(),
        });
      } catch {
        if (!mountedRef.current || stoppedFlowRef.current === id) return;
        setCurrentStep("Connection lost — waiting to reconnect…");
        updateActiveFlow({ step: "Connection lost — waiting to reconnect…" });
        await new Promise((resolve) => setTimeout(resolve, 2500));
        continue;
      }
      if (!mountedRef.current || stoppedFlowRef.current === id) return;
      if (!res.ok) {
        if (res.status >= 500 || res.status === 429) {
          setCurrentStep("Server busy — retrying…");
          updateActiveFlow({ step: "Server busy — retrying…" });
          await new Promise((resolve) => setTimeout(resolve, 2500));
          continue;
        }
        const errData = await res.json().catch(() => null);
        finish(false, errData?.detail || "Failed to secure account.");
        return;
      }
      let data: {
        steps?: string[];
        step?: string;
        credentials?: ActiveFlow["credentials"];
        status?: string;
        email?: string;
        ok?: boolean;
        detail?: string;
        mc_name?: string;
        summary?: {
          mc_name?: string | null;
          primary_email?: string | null;
          auth_secret?: string | null;
        };
      };
      try {
        data = await res.json();
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 2000));
        continue;
      }
      if (!mountedRef.current || stoppedFlowRef.current === id) return;
      if (Array.isArray(data.steps)) setSteps(data.steps);
      if (data.step) setCurrentStep(data.step);
      if (data.credentials) setEarlyCreds(data.credentials);
      const patch: Partial<ActiveFlow> = {
        status:
          data.status === "otp_required"
            ? "otp_required"
            : data.status === "done"
              ? "done"
              : "pending",
      };
      if (Array.isArray(data.steps)) patch.steps = data.steps;
      if (data.step) patch.step = data.step;
      if (data.email) patch.otpEmail = data.email;
      if (data.credentials) patch.credentials = data.credentials;
      updateActiveFlow(patch);
      if (data.status === "otp_required") {
        const alertKey = `${id}:${data.email || ""}`;
        if (otpAlertedRef.current !== alertKey) {
          otpAlertedRef.current = alertKey;
          notifyOtpPrompt(data.email || undefined);
        }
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
  }
  useEffect(() => {
    if (!activeFlow) return;
    if (activeFlow.methodId && activeFlow.methodId !== method.id) return;
    setFlowId(activeFlow.flowId);
    if (Array.isArray(activeFlow.steps) && activeFlow.steps.length) {
      setSteps(activeFlow.steps);
    }
    if (activeFlow.step) setCurrentStep(activeFlow.step);
    if (activeFlow.credentials) setEarlyCreds(activeFlow.credentials);
    setOtpEmail(activeFlow.otpEmail || "");
    setOtpRequired(activeFlow.status === "otp_required");
    if (
      activeFlow.status === "otp_required" &&
      otpAlertedRef.current !== `${activeFlow.flowId}:${activeFlow.otpEmail || ""}`
    ) {
      otpAlertedRef.current = `${activeFlow.flowId}:${activeFlow.otpEmail || ""}`;
      notifyOtpPrompt(activeFlow.otpEmail);
    }
    setLoading(activeFlow.status === "pending");
    if (
      (activeFlow.status === "pending" ||
        activeFlow.status === "otp_required") &&
      lastPolledRef.current !== activeFlow.flowId
    ) {
      lastPolledRef.current = activeFlow.flowId;
      void pollFlow(activeFlow.flowId);
    }
  }, [activeFlow?.flowId, activeFlow?.status]);

  async function cancelFlow() {
    if (!flowId) return;
    stoppedFlowRef.current = flowId;
    try {
      await fetch(`/api/secure/recovery-flow/${flowId}/cancel`, {
        method: "POST",
        headers: authHeaders(),
      });
    } catch {
      // Even if the cancel request fails, stop showing the local run.
    }
    clearActiveFlow();
    finish(false, "Cancelled by you. Steps already applied remain.");
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (
      method.id === "recovery" &&
      passMode === "manual" &&
      manualPassword.length < 8
    ) {
      setResult({
        ok: false,
        message: "Password must be at least 8 characters.",
      });
      return;
    }
    if (
      method.id === "finish" &&
      (!password || !customSecurityEmail || !secret)
    ) {
      setResult({
        ok: false,
        message:
          "Current password, security email, and recovery code are required.",
      });
      return;
    }
    if (method.id === "totp" && !totpAccountId) {
      setResult({ ok: false, message: "Select a secured account first." });
      return;
    }
    void requestOtpNotificationPermission();
    setLoading(true);
    setResult(null);
    setOtpRequired(false);

    if (
      method.id === "recovery" ||
      method.id === "finish" ||
      method.id === "totp"
    ) {
      setSteps(["Starting secure flow…"]);
      setCurrentStep("Starting secure flow…");
      setEarlyCreds(null);
      setSummary(null);
      const body =
        method.id === "recovery"
          ? {
              email,
              recovery_code: secret,
              proxy: proxyChoice || null,
              security_email:
                mailMode === "custom" ? customSecurityEmail : null,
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
                totp_secret: totp.trim() || null,
                proxy: proxyChoice || null,
                primary_alias: primaryAlias.trim() || null,
              };
      const endpoint =
        method.id === "recovery"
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
        lastPolledRef.current = data.flow_id;
        stoppedFlowRef.current = null;
        setActiveFlow({
          flowId: data.flow_id,
          kind: "secure",
          tab: "secure",
          methodId: method.id,
          title: method.title,
          email:
            method.id === "totp"
              ? totpAccounts.find((a) => a.account_id === totpAccountId)
                  ?.ms_email || ""
              : email,
          step: "Starting secure flow…",
          steps: ["Starting secure flow…"],
          status: "pending",
          createdAt: Date.now(),
        });
        await pollFlow(data.flow_id);
      } catch (err) {
        finish(
          false,
          err instanceof Error ? err.message : "Failed to secure account.",
        );
      }
      return;
    }

    const body: Record<string, unknown> = {};
    if (method.bulk) {
      body.entries = bulk
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
    } else {
      body.email = email;
      if (method.id === "password") {
        body.password = password;
        body.totp_secret = totp;
      }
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
        finish(
          true,
          `Secured successfully${mcName ? ` — ${mcName}` : ""}.`,
          mcName,
        );
      } else {
        const errData = await res.json().catch(() => null);
        finish(
          false,
          errData?.detail || errData?.message || "Failed to secure account.",
        );
      }
    } catch (err) {
      finish(
        false,
        err instanceof Error ? err.message : "Failed to secure account.",
      );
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

  function handleProxyAdded(line: string, settings: ProxyPoolSettings) {
    setProxyOptions(settings.proxies);
    setProxyLabels(settings.labels);
    setProxyAssignments(settings.assignments);
    setProxyChoice(line);
    setShowAddProxy(false);
  }

  const proxySelectOptions = [
    { value: "", label: "Auto (assigned to email / proxy pool)" },
    ...proxyOptions.map((line) => ({
      value: line,
      label: formatProxyOption(line, proxyLabels, proxyAssignments),
    })),
  ];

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
  const hasRun =
    loading || otpRequired || steps.length > 0 || !!result || !!summary || !!earlyCreds;

  return (
    <div className="flex flex-1 flex-col gap-4">
      <button
        onClick={onBack}
        className="inline-flex w-fit items-center gap-2 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ArrowLeft className="h-4 w-4" />
        Back to methods
      </button>

      <div className="flex items-start gap-3 border-b border-border pb-5">
        <span className="grid h-10 w-10 shrink-0 place-items-center rounded-md border border-border bg-card text-primary">
          <method.icon className="h-5 w-5" />
        </span>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-display text-2xl font-bold tracking-tight">
              {method.title}
            </h2>
            {method.needs2FA && (
              <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] text-muted-foreground">
                Needs 2FA
              </span>
            )}
            {method.bulk && (
              <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] text-muted-foreground">
                Bulk
              </span>
            )}
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            {method.description}
          </p>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px] lg:items-start">
        <div className="min-w-0 space-y-4">
          <form
            onSubmit={onSubmit}
            className="rounded-lg border border-border bg-card p-5 space-y-5"
          >
            {method.bulk ? (
              <div className="space-y-2">
                <label className="block text-sm font-medium">
                  Entries{" "}
                  <span className="text-muted-foreground">
                    (
                    {method.id === "recovery-bulk"
                      ? "email:recovery_code"
                      : "email:password:totp_secret"}{" "}
                    per line)
                  </span>
                </label>
                <textarea
                  value={bulk}
                  onChange={(e) => setBulk(e.target.value)}
                  rows={8}
                  placeholder={
                    method.id === "recovery-bulk"
                      ? "alex@example.com:ABCD-EFGH-IJKL"
                      : "alex@example.com:password123:JBSWY3DPEHPK3PXP"
                  }
                  className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                  required
                />
              </div>
            ) : (
              <>
                {method.id !== "totp" && (
                  <div className="space-y-2">
                    <label className="block text-sm font-medium">Email</label>
                    <input
                      type="email"
                      name="email"
                      autoComplete="off"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@example.com"
                      className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                      required
                    />
                  </div>
                )}
                {method.id === "totp" && (
                  <>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Secured account
                      </label>
                      <SimpleSelect
                        value={totpAccountId}
                        onValueChange={(id) => {
                          setTotpAccountId(id);
                          const acct = totpAccounts.find(
                            (a) => a.account_id === id,
                          );
                          if (acct?.mc_name) {
                            const match = Object.entries(proxyLabels).find(
                              ([, label]) =>
                                (label || "").trim().toLowerCase() ===
                                acct.mc_name!.trim().toLowerCase(),
                            );
                            if (match) setProxyChoice(match[0]);
                          }
                        }}
                        title="Secured account"
                        options={[
                          { value: "", label: "Select a secured account…" },
                          ...totpAccounts.map((a) => ({
                            value: a.account_id,
                            label:
                              (a.mc_name || "—") +
                              " — " +
                              (a.ms_email || a.account_id),
                          })),
                        ]}
                      />
                      <p className="text-xs text-muted-foreground">
                        Uses the stored email, password, and security email.
                        Microsoft will send a login OTP; enter it below when
                        prompted.
                      </p>
                    </div>
                    <label className="flex items-start gap-2 rounded-md border border-border bg-background px-3 py-2.5 text-sm">
                      <input
                        type="checkbox"
                        checked={totpEnableTfa}
                        onChange={(e) => setTotpEnableTfa(e.target.checked)}
                        className="mt-0.5"
                      />
                      <span>
                        Also enable the 2FA requirement
                        <span className="block text-xs text-muted-foreground">
                          Leave off to only add the authenticator as a login
                          method.
                        </span>
                      </span>
                    </label>
                    <ProxySelectWithHealth
                      value={proxyChoice}
                      onValueChange={setProxyChoice}
                      options={proxySelectOptions}
                      proxies={proxyOptions}
                      assignments={proxyAssignments}
                      email={email}
                      onAddProxy={() => setShowAddProxy(true)}
                    />
                  </>
                )}
                {method.id === "recovery" && (
                  <>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Recovery code
                      </label>
                      <input
                        type="text"
                        name="recovery-code"
                        autoComplete="off"
                        spellCheck={false}
                        value={secret}
                        onChange={(e) => setSecret(e.target.value)}
                        placeholder="ABCD-EFGH-IJKL-MNOP"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                    </div>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div className="space-y-2">
                        <label className="block text-sm font-medium">
                          New security email
                        </label>
                        <SimpleSelect
                          value={mailMode}
                          onValueChange={(v) =>
                            setMailMode(v as "domain" | "custom")
                          }
                          title="New security email"
                          options={[
                            {
                              value: "domain",
                              label: `Auto-generate @${domain || "domain"}`,
                            },
                            { value: "custom", label: "Use my own email" },
                          ]}
                        />
                        {mailMode === "custom" && (
                          <input
                            type="email"
                            value={customSecurityEmail}
                            onChange={(e) =>
                              setCustomSecurityEmail(e.target.value)
                            }
                            placeholder="you@example.com"
                            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                            required
                          />
                        )}
                      </div>
                      <div className="space-y-2">
                        <label className="block text-sm font-medium">
                          New password
                        </label>
                        <SimpleSelect
                          value={passMode}
                          onValueChange={(v) =>
                            setPassMode(v as "random" | "manual")
                          }
                          title="New password mode"
                          options={[
                            {
                              value: "random",
                              label: "Generate random password",
                            },
                            {
                              value: "manual",
                              label: "Enter password manually",
                            },
                          ]}
                        />
                        {passMode === "manual" && (
                          <div className="relative">
                            <input
                              type="text"
                              name="new-password"
                              autoComplete="off"
                              spellCheck={false}
                              data-lpignore="true"
                              data-1p-ignore
                              style={
                                {
                                  WebkitTextSecurity: showManualPassword
                                    ? "none"
                                    : "disc",
                                } as CSSProperties
                              }
                              value={manualPassword}
                              onChange={(e) =>
                                setManualPassword(e.target.value)
                              }
                              placeholder="Minimum 8 characters"
                              minLength={8}
                              className="w-full rounded-md border border-border bg-background px-3 py-2 pr-11 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                              required
                            />
                            <button
                              type="button"
                              onClick={() => setShowManualPassword((v) => !v)}
                              aria-label={
                                showManualPassword
                                  ? "Hide password"
                                  : "Show password"
                              }
                              className="absolute right-2 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-md text-muted-foreground transition hover:bg-card hover:text-foreground"
                            >
                              {showManualPassword ? (
                                <EyeOff className="h-4 w-4" />
                              ) : (
                                <Eye className="h-4 w-4" />
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        New primary alias{" "}
                        <span className="text-muted-foreground">
                          (optional — @outlook.com)
                        </span>
                      </label>
                      <div className="flex overflow-hidden rounded-lg border border-border bg-background transition focus-within:border-[--primary] focus-within:ring-2 focus-within:ring-[--primary]/30">
                        <input
                          type="text"
                          name="primary-alias"
                          autoComplete="off"
                          spellCheck={false}
                          value={primaryAlias}
                          onChange={(e) =>
                            setPrimaryAlias(
                              e.target.value.replace(/@outlook\.com$/i, ""),
                            )
                          }
                          placeholder="gusbus1235.killerlando995"
                          className="min-w-0 flex-1 bg-transparent px-4 py-2.5 font-mono text-sm outline-none"
                        />
                        <span className="flex items-center border-l border-border bg-background px-3 font-mono text-xs text-muted-foreground">
                          @outlook.com
                        </span>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        Leave blank to auto-generate a `sunny...@outlook.com`
                        primary. Use e.g. `minecraftIGN.securityEmailLocalPart`.
                      </p>
                    </div>
                    <ProxySelectWithHealth
                      value={proxyChoice}
                      onValueChange={setProxyChoice}
                      options={proxySelectOptions}
                      proxies={proxyOptions}
                      assignments={proxyAssignments}
                      email={email}
                      onAddProxy={() => setShowAddProxy(true)}
                    >
                      {mailMode === "custom" && (
                        <p className="text-xs text-muted-foreground">
                          Microsoft will send verification codes to your custom
                          security email. You will be prompted here to enter
                          each code.
                        </p>
                      )}
                    </ProxySelectWithHealth>
                  </>
                )}
                {method.id === "password" && (
                  <>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Password
                      </label>
                      <input
                        type="text"
                        name="ms-password"
                        autoComplete="off"
                        spellCheck={false}
                        data-lpignore="true"
                        data-1p-ignore
                        style={
                          {
                            WebkitTextSecurity: "disc",
                          } as CSSProperties
                        }
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="123456"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Authenticator secret (TOTP)
                      </label>
                      <input
                        type="text"
                        name="totp-secret"
                        autoComplete="off"
                        spellCheck={false}
                        value={totp}
                        onChange={(e) => setTotp(e.target.value)}
                        placeholder="JBSWY3DPEHPK3PXP"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                    </div>
                  </>
                )}
                {method.id === "finish" && (
                  <>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Current security email
                      </label>
                      <input
                        type="email"
                        name="security-email"
                        autoComplete="off"
                        value={customSecurityEmail}
                        onChange={(e) => setCustomSecurityEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                      <p className="text-xs text-muted-foreground">
                        Microsoft will send login OTPs here; you will be
                        prompted to enter them.
                      </p>
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Current password
                      </label>
                      <div className="relative">
                        <input
                          type="text"
                          name="current-password"
                          autoComplete="off"
                          spellCheck={false}
                          data-lpignore="true"
                          data-1p-ignore
                          style={
                            {
                              WebkitTextSecurity: showManualPassword
                                ? "none"
                                : "disc",
                            } as CSSProperties
                          }
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="Current Microsoft password"
                          className="w-full rounded-md border border-border bg-background px-3 py-2 pr-11 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                          required
                        />
                        <button
                          type="button"
                          onClick={() => setShowManualPassword((v) => !v)}
                          aria-label={
                            showManualPassword
                              ? "Hide password"
                              : "Show password"
                          }
                          className="absolute right-2 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-md text-muted-foreground transition hover:bg-card hover:text-foreground"
                        >
                          {showManualPassword ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Current Recovery code
                      </label>
                      <input
                        type="text"
                        name="recovery-code"
                        autoComplete="off"
                        spellCheck={false}
                        value={secret}
                        onChange={(e) => setSecret(e.target.value)}
                        placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                        required
                      />
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        Authenticator secret{" "}
                        <span className="text-muted-foreground">
                          (optional — skips email OTP)
                        </span>
                      </label>
                      <input
                        type="text"
                        name="totp-secret"
                        autoComplete="off"
                        spellCheck={false}
                        value={totp}
                        onChange={(e) => setTotp(e.target.value)}
                        placeholder="udbah7klc4getf74"
                        className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
                      />
                      <p className="text-xs text-muted-foreground">
                        Use an existing authenticator secret to log in with
                        password + TOTP instead of a security-email code.
                      </p>
                    </div>
                    <div className="space-y-2">
                      <label className="block text-sm font-medium">
                        New primary alias{" "}
                        <span className="text-muted-foreground">
                          (optional — @outlook.com)
                        </span>
                      </label>
                      <div className="flex overflow-hidden rounded-lg border border-border bg-background transition focus-within:border-[--primary] focus-within:ring-2 focus-within:ring-[--primary]/30">
                        <input
                          type="text"
                          name="primary-alias"
                          autoComplete="off"
                          spellCheck={false}
                          value={primaryAlias}
                          onChange={(e) =>
                            setPrimaryAlias(
                              e.target.value.replace(/@outlook\.com$/i, ""),
                            )
                          }
                          placeholder="gusbus1235.killerlando995"
                          className="min-w-0 flex-1 bg-transparent px-4 py-2.5 font-mono text-sm outline-none"
                        />
                        <span className="flex items-center border-l border-border bg-background px-3 font-mono text-xs text-muted-foreground">
                          @outlook.com
                        </span>
                      </div>
                    </div>
                    <ProxySelectWithHealth
                      value={proxyChoice}
                      onValueChange={setProxyChoice}
                      options={proxySelectOptions}
                      proxies={proxyOptions}
                      assignments={proxyAssignments}
                      email={email}
                      onAddProxy={() => setShowAddProxy(true)}
                    />
                  </>
                )}
              </>
            )}

            {result && (
              <div
                className={`flex items-start gap-2 rounded-md border px-4 py-3 text-sm ${result.ok ? "border-[--accent]/40 bg-[--accent]/10 text-[--accent]" : "border-destructive/40 bg-destructive/10 text-destructive-foreground"}`}
              >
                {result.ok ? (
                  <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" />
                ) : (
                  <CircleX className="mt-0.5 h-4 w-4 shrink-0" />
                )}
                <span>{result.message}</span>
              </div>
            )}

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={onBack}
                className="inline-flex h-10 items-center justify-center rounded-md border border-border bg-background px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/40"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={loading || otpRequired}
                aria-busy={loading}
                className="inline-flex h-10 items-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-60"
              >
                <ShieldCheck className="h-4 w-4" />
                {method.id === "totp" ? "Add authenticator" : "Secure"}
              </button>
            </div>
          </form>
        </div>

        <aside
          className={`space-y-4 lg:sticky lg:top-24 ${
            loading || otpRequired || steps.length > 0
              ? "order-first lg:order-none"
              : ""
          }`}
        >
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
              <div className="flex items-center gap-1.5">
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
                {(loading || otpRequired) && flowId && (
                  <button
                    type="button"
                    onClick={cancelFlow}
                    className="inline-flex h-6 items-center gap-1 rounded-md border border-destructive/40 bg-destructive/10 px-2 text-[10px] font-semibold uppercase tracking-[0.06em] text-destructive-foreground transition-colors hover:bg-destructive/20"
                  >
                    <CircleX className="h-3 w-3" />
                    Cancel
                  </button>
                )}
              </div>
            </div>
            <div className="px-4 py-4">
              {!hasRun && (
                <div className="flex items-start gap-2.5 text-sm text-muted-foreground">
                  <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-muted-foreground/40" />
                  <p>
                    No run yet. Progress will appear here when you submit the
                    form.
                  </p>
                </div>
              )}
              {result && steps.length === 0 && !summary && !earlyCreds && (
                <p
                  className={`flex items-start gap-2 text-sm ${result.ok ? "text-[--accent]" : "text-destructive-foreground"}`}
                >
                  {result.ok ? (
                    <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" />
                  ) : (
                    <CircleX className="mt-0.5 h-4 w-4 shrink-0" />
                  )}
                  <span>{result.message}</span>
                </p>
              )}
              {(loading || otpRequired || steps.length > 0) && (
                <div className="space-y-3">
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
              )}
              {otpRequired && (
                <div className="mt-3 space-y-2.5 rounded-lg border border-[--primary]/40 bg-[--primary]/10 p-3">
                  <p className="flex items-center gap-2 text-xs font-semibold text-[--primary]">
                    <KeyRound className="h-3.5 w-3.5" />
                    Enter verification code
                  </p>
                  <p className="text-[11px] leading-4 text-muted-foreground">
                    Sent to{" "}
                    <span className="break-all font-mono text-foreground">
                      {otpEmail}
                    </span>
                  </p>
                  <input
                    type="text"
                    name="otp"
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    spellCheck={false}
                    autoCapitalize="off"
                    autoCorrect="off"
                    data-lpignore="true"
                    data-1p-ignore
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
                    {otpSubmitting ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : null}
                    Submit code
                  </button>
                </div>
              )}
            </div>
          </section>
          {earlyCreds && !summary && (
            <div className="space-y-2 rounded-md border border-[--accent]/40 bg-[--accent]/10 p-4">
              <p className="flex items-center gap-2 text-sm font-medium">
                <FileKey className="h-4 w-4" />
                {result && !result.ok
                  ? "Credentials from this attempt. Save these now."
                  : "Credentials ready. Save these now; securing continues."}
              </p>
              <div className="space-y-1 break-all font-mono text-xs">
                <div>
                  <span className="text-muted-foreground">
                    Security email:{" "}
                  </span>
                  {earlyCreds.security_email || "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Password: </span>
                  {earlyCreds.password || "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Recovery code: </span>
                  {earlyCreds.recovery_code || "—"}
                </div>
                {earlyCreds.auth_secret &&
                !["Disabled", "Failed", "Unknown"].includes(
                  earlyCreds.auth_secret,
                ) ? (
                  <div>
                    <span className="text-muted-foreground">
                      Authenticator secret:{" "}
                    </span>
                    {earlyCreds.auth_secret}
                  </div>
                ) : null}
              </div>
            </div>
          )}
          {summary && (
            <div className="space-y-3 rounded-md border border-[--accent]/40 bg-[--accent]/10 p-4">
              <div>
                <p className="flex items-center gap-2 text-sm font-medium">
                  <ClipboardCheck className="h-4 w-4" />
                  {method.id === "totp"
                    ? "Authenticator added. Account summary."
                    : "Secure complete. Final account summary."}
                </p>
                <p className="text-xs text-muted-foreground">
                  {method.id === "totp"
                    ? "Save the authenticator secret; nothing else was changed."
                    : "Save these credentials. The account is ready."}
                </p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {[
                  ["Primary email", summary.primary_email],
                  ["Security email", summary.security_email],
                  ["Password", summary.password],
                  ["Recovery code", summary.recovery_code],
                  [
                    "Minecraft",
                    summary.mc_name
                      ? `${summary.mc_name}${summary.mc_method ? ` (${summary.mc_method})` : ""}`
                      : null,
                  ],
                  ...(summary.auth_secret &&
                  !["Disabled", "Failed", "Unknown"].includes(
                    summary.auth_secret,
                  )
                    ? [["Authenticator secret", summary.auth_secret]]
                    : []),
                ].map(([label, value]) => (
                  <div
                    key={String(label)}
                    className="rounded-md border border-border bg-background px-3 py-2"
                  >
                    <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                      {label}
                    </div>
                    <div className="mt-0.5 break-all font-mono text-xs text-foreground">
                      {value || "—"}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </aside>
      </div>
      {showAddProxy && (
        <AddProxyDialog
          onClose={() => setShowAddProxy(false)}
          onAdded={handleProxyAdded}
        />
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
  const [proxyAssignments, setProxyAssignments] = useState<
    Record<string, string>
  >({});
  const [showAddProxy, setShowAddProxy] = useState(false);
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
        body: JSON.stringify({
          email,
          recovery_code: recoveryCode,
          proxy: proxyChoice || null,
        }),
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

  function handleProxyAdded(line: string, settings: ProxyPoolSettings) {
    setProxyOptions(settings.proxies);
    setProxyLabels(settings.labels);
    setProxyAssignments(settings.assignments);
    setProxyChoice(line);
    setShowAddProxy(false);
  }

  return (
    <div className="max-w-3xl rounded-lg border border-border bg-card p-5">
      <div className="flex items-start gap-3 border-b border-border pb-4">
        <span className="grid h-9 w-9 shrink-0 place-items-center rounded-md border border-border bg-background text-primary">
          <ShieldCheck className="h-4 w-4" />
        </span>
        <div>
          <h2 className="font-display text-lg font-semibold">
            Read-only account check
          </h2>
          <p className="mt-0.5 text-sm text-muted-foreground">
            Checks Microsoft lock status and validates the recovery code without
            changing anything.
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
              onChange={(e) => setEmail(e.target.value)}
              placeholder="account@outlook.com"
              className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              required
            />
          </div>
          <div className="space-y-2">
            <label className="block text-sm font-medium">Recovery code</label>
            <input
              type="text"
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
              placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
              className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-[--primary] focus:ring-2 focus:ring-[--primary]/30"
              required
            />
          </div>
        </div>
        <div className="grid gap-4 sm:grid-cols-[1fr_auto] sm:items-end">
          <ProxySelectWithHealth
            value={proxyChoice}
            onValueChange={setProxyChoice}
            options={[
              { value: "", label: "Auto (assigned to email / proxy pool)" },
              ...proxyOptions.map((line) => ({
                value: line,
                label: formatProxyOption(line, proxyLabels, proxyAssignments),
              })),
            ]}
            proxies={proxyOptions}
            assignments={proxyAssignments}
            email={email}
            onAddProxy={() => setShowAddProxy(true)}
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-border bg-background px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/40 disabled:opacity-60"
          >
            {loading ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <ShieldCheck className="h-4 w-4" />
            )}
            {loading ? "Checking" : "Run check"}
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
          <div
            className={`rounded-md border px-4 py-3 text-sm ${result.locked ? "border-destructive/40 bg-destructive/10" : result.lock_status === "clear" ? "border-[--accent]/40 bg-[--accent]/10" : "border-border bg-background"}`}
          >
            <p className="flex items-center gap-2 font-medium">
              <Lock className="h-4 w-4" />
              Lock check:{" "}
              {result.locked
                ? "Locked"
                : result.lock_status === "clear"
                  ? "Not locked"
                  : "Unknown"}
            </p>
            {result.lock_reason && (
              <p className="mt-1 text-xs text-muted-foreground">
                {result.lock_reason}
              </p>
            )}
            {result.lock_status === "unknown" && (
              <p className="mt-1 text-xs text-muted-foreground">
                Lock-check API was unavailable; result is inconclusive.
              </p>
            )}
          </div>
          <div
            className={`rounded-md border px-4 py-3 text-sm ${result.recovery_code_status === "ok" ? "border-[--accent]/40 bg-[--accent]/10" : result.recovery_code_status === "bad" ? "border-destructive/40 bg-destructive/10" : "border-border bg-background"}`}
          >
            <p className="flex items-center gap-2 font-medium">
              <KeyRound className="h-4 w-4" />
              Recovery code:{" "}
              {result.recovery_code_status === "ok"
                ? "Valid"
                : result.recovery_code_status === "bad"
                  ? "Invalid"
                  : "Inconclusive"}
            </p>
            {result.recovery_code_reason && (
              <p className="mt-1 text-xs text-muted-foreground">
                {result.recovery_code_reason}
              </p>
            )}
          </div>
        </div>
      )}
      {showAddProxy && (
        <AddProxyDialog
          onClose={() => setShowAddProxy(false)}
          onAdded={handleProxyAdded}
        />
      )}
    </div>
  );
}

export function Secure() {
  const { activeFlow } = useActiveFlow();
  const navigate = useNavigate();
  const search = useSearch({ strict: false }) as {
    method?: string;
    view?: string;
  };
  const [selected, setSelected] = useState<Method | null>(() => {
    const fromUrl = methods.find((m) => m.id === search.method);
    return fromUrl ? fromUrl.id : null;
  });
  const [view, setView] = useState<"single" | "bulk" | "check">(
    search.view === "bulk" || search.view === "check"
      ? search.view
      : "single",
  );
  const goSecureUrl = (next: { method?: Method; view?: string }) => {
    navigate({
      to: "/dashboard/$tab",
      params: { tab: "secure" },
      search: next.method
        ? { method: next.method }
        : next.view && next.view !== "single"
          ? { view: next.view }
          : {},
    });
  };
  useEffect(() => {
    const fromUrl = methods.find((m) => m.id === search.method);
    if (fromUrl) {
      setSelected(fromUrl.id);
    } else if (!activeFlow?.methodId) {
      setSelected(null);
    }
  }, [search.method, activeFlow?.methodId]);
  useEffect(() => {
    if (search.view === "bulk" || search.view === "check") {
      setView(search.view);
    } else if (search.view === undefined) {
      setView("single");
    }
  }, [search.view]);
  useEffect(() => {
    if (activeFlow?.methodId) {
      setSelected(activeFlow.methodId as Method);
      if (search.method !== activeFlow.methodId) {
        navigate({
          to: "/dashboard/$tab",
          params: { tab: "secure" },
          search: { method: activeFlow.methodId },
          replace: true,
        });
      }
    }
  }, [activeFlow?.methodId]);
  const current = methods.find((m) => m.id === (selected || activeFlow?.methodId));

  if (current) {
    return (
      <div className="flex flex-1 flex-col">
        <SecureForm
          method={current}
          onBack={() => {
            setSelected(null);
            goSecureUrl({});
          }}
        />
      </div>
    );
  }

  const singleMethods = methods.filter((m) => !m.bulk);
  const bulkMethods = methods.filter((m) => m.bulk);
  const tabs: {
    id: "single" | "bulk" | "check";
    label: string;
    icon: typeof ShieldCheck;
  }[] = [
    { id: "single", label: "Secure one account", icon: ShieldCheck },
    { id: "bulk", label: "Bulk", icon: Users },
    { id: "check", label: "Read-only check", icon: ClipboardCheck },
  ];

  const renderMethods = (list: typeof methods) => (
    <div className="overflow-hidden rounded-lg border border-border bg-card">
      {list.map((m) => (
        <button
          key={m.id}
          onClick={() => {
            setSelected(m.id);
            goSecureUrl({ method: m.id });
          }}
          className="group flex w-full items-start gap-4 border-b border-border px-4 py-4 text-left transition-colors last:border-b-0 hover:bg-muted/40"
        >
          <span className="mt-0.5 grid h-9 w-9 shrink-0 place-items-center rounded-md border border-border bg-background text-primary">
            <m.icon className="h-4 w-4" />
          </span>
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-display text-base font-semibold text-foreground">
                {m.title}
              </span>
              {m.needs2FA && (
                <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] text-muted-foreground">
                  Needs 2FA
                </span>
              )}
              {m.bulk && (
                <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] text-muted-foreground">
                  Bulk
                </span>
              )}
            </span>
            <span className="mt-1 block text-sm text-muted-foreground">
              {m.description}
            </span>
          </span>
          <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-muted-foreground transition-colors group-hover:text-primary" />
        </button>
      ))}
    </div>
  );

  return (
    <div className="flex flex-1 flex-col">
      <div>
        <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-primary">
          Dashboard
        </p>
        <h1 className="mt-1 font-display text-3xl font-bold tracking-tight">
          Secure accounts
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Run a Microsoft recovery flow, add an authenticator, or check an
          account without changing it.
        </p>
      </div>

      <div
        className="no-scrollbar mt-6 flex gap-6 overflow-x-auto overflow-y-hidden border-b border-border"
        role="tablist"
        aria-label="Secure sections"
      >
        {tabs.map((tab) => (
          <button
            key={tab.id}
            role="tab"
            aria-selected={view === tab.id}
            onClick={() => {
            setView(tab.id);
            goSecureUrl({ view: tab.id });
          }}
            className={`-mb-px shrink-0 border-b-2 px-1 pb-3 text-sm font-medium transition-colors ${
              view === tab.id
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <span className="inline-flex items-center gap-2">
              <tab.icon
                className={`h-3.5 w-3.5 ${view === tab.id ? "text-primary" : "text-muted-foreground"}`}
              />
              {tab.label}
            </span>
          </button>
        ))}
      </div>

      <div className="mt-6 max-w-4xl" role="tabpanel">
        {view === "single" && (
          <section className="space-y-3">
            <div>
              <h2 className="font-display text-lg font-semibold">
                Choose a method
              </h2>
              <p className="mt-0.5 text-sm text-muted-foreground">
                Each method uses a different set of credentials from the
                account.
              </p>
            </div>
            {renderMethods(singleMethods)}
          </section>
        )}
        {view === "bulk" && (
          <section className="space-y-3">
            <div>
              <h2 className="font-display text-lg font-semibold">
                Bulk secure
              </h2>
              <p className="mt-0.5 text-sm text-muted-foreground">
                Paste one account per line. The bot processes entries in order.
              </p>
            </div>
            {renderMethods(bulkMethods)}
          </section>
        )}
        {view === "check" && <AccountCheckCard />}
      </div>
    </div>
  );
}
