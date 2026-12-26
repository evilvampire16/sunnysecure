import { useRef, useState } from "react";
import {
  CircleCheck,
  CircleX,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { authHeaders } from "./context";
import { notifyOtpPrompt, requestOtpNotificationPermission } from "@/lib/otpAlert";

type Action =
  | "sync"
  | "remove_totp"
  | "enable_tfa"
  | "disable_tfa"
  | "change_password";

const ACTION_TITLES: Record<Action, string> = {
  sync: "Sync & clean",
  remove_totp: "Remove TOTP",
  enable_tfa: "Enable 2FA requirement",
  disable_tfa: "Disable 2FA requirement",
  change_password: "Change password",
};

function endpointFor(action: Action): string {
  switch (action) {
    case "sync":
      return "/api/secure/sync-flow";
    case "remove_totp":
      return "/api/secure/remove-totp-flow";
    case "enable_tfa":
    case "disable_tfa":
      return "/api/secure/tfa-flow";
    case "change_password":
      return "/api/secure/change-password-flow";
  }
}

function successMessage(action: Action, data: any): string {
  const summary = data.summary || {};
  const res = data.action_result || {};
  if (action === "remove_totp") {
    const count = Array.isArray(res.removed) ? res.removed.length : 0;
    return `Removed ${count} authenticator proof${count === 1 ? "" : "s"}.`;
  }
  if (action === "enable_tfa") return "2FA requirement enabled.";
  if (action === "disable_tfa") return "2FA requirement disabled.";
  if (action === "change_password") {
    return summary.password
      ? `Password changed. New password: ${summary.password}`
      : "Password changed.";
  }
  if (action === "sync") {
    const cards = Array.isArray(res.sync?.cards_removed)
      ? res.sync.cards_removed.length
      : 0;
    return `Sync and cleanup finished${cards ? ` — removed ${cards} payment card${cards === 1 ? "" : "s"}` : ""}.`;
  }
  return "Done.";
}

export function ExistingAccountActions({
  accountId,
  onUpdated,
}: {
  accountId: string;
  onUpdated?: () => void | Promise<void>;
}) {
  const [busy, setBusy] = useState<Action | null>(null);
  const [flowId, setFlowId] = useState<string | null>(null);
  const [steps, setSteps] = useState<string[]>([]);
  const [currentStep, setCurrentStep] = useState("");
  const [otpRequired, setOtpRequired] = useState(false);
  const [otpEmail, setOtpEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpSubmitting, setOtpSubmitting] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(
    null,
  );
  const otpAlertedRef = useRef<string | null>(null);

  function finish(ok: boolean, message: string) {
    setResult({ ok, message });
    if (ok && busy === "change_password") setNewPassword("");
    setBusy(null);
    setFlowId(null);
    setOtpRequired(false);
    setOtpCode("");
    if (ok) {
      toast.success(message);
      void onUpdated?.();
    } else {
      toast.error(message);
    }
  }

  async function pollFlow(id: string, action: Action) {
    try {
      while (true) {
        const res = await fetch(`/api/secure/recovery-flow/${id}`, {
          headers: authHeaders(),
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => null);
          finish(false, errData?.detail || "Account action failed.");
          return;
        }
        const data = await res.json();
        if (Array.isArray(data.steps)) setSteps(data.steps);
        if (data.step) setCurrentStep(data.step);
        if (data.status === "otp_required") {
          const alertKey = `${id}:${data.email || ""}`;
          if (otpAlertedRef.current !== alertKey) {
            otpAlertedRef.current = alertKey;
            notifyOtpPrompt(data.email || undefined);
          }
          setOtpEmail(data.email || "");
          setOtpRequired(true);
          return;
        }
        if (data.status === "done") {
          if (data.ok) finish(true, successMessage(action, data));
          else finish(false, data.detail || "Account action failed.");
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 1200));
      }
    } catch (err) {
      finish(
        false,
        err instanceof Error ? err.message : "Account action failed.",
      );
    }
  }

  async function runAction(action: Action) {
    if (busy) return;
    if (
      action === "remove_totp" &&
      !window.confirm(
        "Remove the authenticator (TOTP) from this account? The 2FA requirement will be disabled and the stored authenticator secret cleared.",
      )
    ) {
      return;
    }
    if (
      action === "disable_tfa" &&
      !window.confirm(
        "Disable the 2FA requirement? The existing authenticator login method stays on the account.",
      )
    ) {
      return;
    }

    void requestOtpNotificationPermission();
    setBusy(action);
    setResult(null);
    setSteps([`Starting ${ACTION_TITLES[action].toLowerCase()}…`]);
    setCurrentStep(`Starting ${ACTION_TITLES[action].toLowerCase()}…`);
    setOtpRequired(false);
    setOtpEmail("");
    setOtpCode("");

    const body: Record<string, unknown> = { account_id: accountId };
    if (action === "enable_tfa") body.enabled = true;
    if (action === "disable_tfa") body.enabled = false;
    if (action === "change_password") {
      body.new_password = newPassword.trim() || null;
    }

    try {
      const res = await fetch(endpointFor(action), {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        finish(false, errData?.detail || "Failed to start account action.");
        return;
      }
      const data = await res.json();
      setFlowId(data.flow_id);
      await pollFlow(data.flow_id, action);
    } catch (err) {
      finish(
        false,
        err instanceof Error ? err.message : "Failed to start account action.",
      );
    }
  }

  async function submitOtp() {
    if (!flowId || !otpCode.trim() || !busy) return;
    setOtpSubmitting(true);
    try {
      const res = await fetch(`/api/secure/recovery-flow/${flowId}/otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ code: otpCode.trim() }),
      });
      if (res.ok) {
        setOtpRequired(false);
        setOtpCode("");
        setOtpSubmitting(false);
        await pollFlow(flowId, busy);
        return;
      }
      const errData = await res.json().catch(() => null);
      setOtpSubmitting(false);
      if (res.status === 409) {
        setOtpRequired(false);
        await pollFlow(flowId, busy);
        return;
      }
      toast.error(errData?.detail || "Failed to submit code");
    } catch (err) {
      setOtpSubmitting(false);
      toast.error(
        err instanceof Error ? err.message : "Failed to submit code",
      );
    }
  }

  const disabled = busy !== null;

  return (
    <section className="space-y-4 rounded-lg border border-border bg-card p-4">
      <div>
        <h2 className="font-display text-lg font-semibold">Account actions</h2>
        <p className="mt-0.5 text-sm text-muted-foreground">
          Sign in to Microsoft with the stored credentials to manage the
          authenticator, 2FA requirement, password, or run sync and cleanup.
        </p>
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => runAction("sync")}
          disabled={disabled}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-border bg-background px-3 text-sm font-medium text-foreground transition-colors hover:border-primary/60 disabled:opacity-60"
        >
          {busy === "sync" ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <RefreshCw className="h-4 w-4" />
          )}
          Sync &amp; clean
        </button>
        <button
          type="button"
          onClick={() => runAction("remove_totp")}
          disabled={disabled}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-destructive/50 bg-destructive/10 px-3 text-sm font-medium text-destructive-foreground transition-colors hover:bg-destructive/20 disabled:opacity-60"
        >
          {busy === "remove_totp" ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Trash2 className="h-4 w-4" />
          )}
          Remove TOTP
        </button>
        <button
          type="button"
          onClick={() => runAction("enable_tfa")}
          disabled={disabled}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-border bg-background px-3 text-sm font-medium text-foreground transition-colors hover:border-primary/60 disabled:opacity-60"
        >
          {busy === "enable_tfa" ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <ShieldCheck className="h-4 w-4" />
          )}
          Enable 2FA requirement
        </button>
        <button
          type="button"
          onClick={() => runAction("disable_tfa")}
          disabled={disabled}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-border bg-background px-3 text-sm font-medium text-foreground transition-colors hover:border-primary/60 disabled:opacity-60"
        >
          {busy === "disable_tfa" ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <ShieldOff className="h-4 w-4" />
          )}
          Disable 2FA requirement
        </button>
      </div>

      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          type="text"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          disabled={disabled}
          placeholder="New password (leave blank to generate)"
          autoComplete="new-password"
          className="min-w-0 flex-1 rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition placeholder:font-sans placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-primary/30 disabled:opacity-60"
        />
        <button
          type="button"
          onClick={() => runAction("change_password")}
          disabled={disabled || (!!newPassword.trim() && newPassword.trim().length < 8)}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-60"
        >
          {busy === "change_password" ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Lock className="h-4 w-4" />
          )}
          Change password
        </button>
      </div>

      {otpRequired && (
        <div className="space-y-3 rounded-md border border-primary/40 bg-primary/10 p-4">
          <p className="flex items-center gap-2 text-sm font-medium">
            <KeyRound className="h-4 w-4 text-primary" />
            Verification code required
          </p>
          <p className="text-xs text-muted-foreground">
            Enter the code sent to{" "}
            <span className="font-mono text-foreground">{otpEmail}</span>.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row">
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
              onChange={(e) => setOtpCode(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void submitOtp();
                }
              }}
              placeholder="12345678"
              className="min-w-0 flex-1 rounded-md border border-border bg-background px-3 py-2 font-mono text-sm outline-none transition focus:border-primary focus:ring-2 focus:ring-primary/30"
            />
            <button
              type="button"
              onClick={() => void submitOtp()}
              disabled={otpSubmitting || !otpCode.trim()}
              className="inline-flex h-10 items-center justify-center gap-2 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-60"
            >
              {otpSubmitting ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : null}
              Submit code
            </button>
          </div>
        </div>
      )}

      {(busy || steps.length > 0) && (
        <div className="rounded-md border border-border bg-background p-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {busy && !otpRequired ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-primary" />
            ) : null}
            {busy ? ACTION_TITLES[busy] : "Run status"}
          </div>
          {busy && currentStep && (
            <p className="mt-2 text-sm text-foreground">{currentStep}</p>
          )}
          {steps.length > 0 && (
            <ol className="mt-2 space-y-1.5 text-xs text-muted-foreground">
              {steps.slice(-8).map((stepText, i, arr) => (
                <li key={`${i}-${stepText}`} className="flex items-start gap-2">
                  {i === arr.length - 1 && busy && !otpRequired ? (
                    <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-primary" />
                  ) : (
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-muted-foreground/60" />
                  )}
                  <span>{stepText}</span>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}

      {result && (
        <div
          className={`flex items-start gap-2 rounded-md border px-4 py-3 text-sm ${
            result.ok
              ? "border-[--accent]/40 bg-[--accent]/10 text-[--accent]"
              : "border-destructive/40 bg-destructive/10 text-destructive-foreground"
          }`}
        >
          {result.ok ? (
            <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <CircleX className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span className="break-all">{result.message}</span>
        </div>
      )}
    </section>
  );
}
