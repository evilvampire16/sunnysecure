import { useState, useCallback, useRef, useEffect } from "react";
import { useNavigate } from "@tanstack/react-router";
import { ArrowRight, Loader2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { notifyOtpPrompt, notifySecureResult } from "@/lib/otpAlert";
import { useAuth } from "@/lib/auth";
import {
  ActiveFlowContext,
  NotificationContext,
  authHeaders,
  type ActiveFlow,
  type Tab,
  type Notification,
} from "./context";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { Overview } from "./Overview";
import { Accounts } from "./Accounts";
import { AutobuyAccounts } from "./AutobuyAccounts";
import { EmailsPanel } from "./EmailsPanel";
import { Secure } from "./Secure";
import { SettingsPanel } from "./SettingsPanel";
import { BotConfigPanel } from "./BotConfigPanel";
import { ProxyPanel } from "./ProxyPanel";

const ACTIVE_FLOW_KEY = "autosecure_active_flow";

function loadStoredFlow(): ActiveFlow | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(ACTIVE_FLOW_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveFlow;
    if (!parsed?.flowId) return null;
    if (Date.now() - (parsed.createdAt || 0) > 2 * 60 * 60 * 1000) {
      window.localStorage.removeItem(ACTIVE_FLOW_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function DashboardShell({ tab }: { tab: Tab }) {
  const { isAuthenticated } = useAuth();
  const navigate = useNavigate();
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const notifId = useRef(0);
  const [activeFlow, setActiveFlowState] = useState<ActiveFlow | null>(
    loadStoredFlow,
  );
  const [cancellingFlow, setCancellingFlow] = useState(false);
  const otpAlertedRef = useRef<Set<string>>(new Set());
  const tabRef = useRef(tab);
  tabRef.current = tab;

  useEffect(() => {
    try {
      if (activeFlow) {
        window.localStorage.setItem(ACTIVE_FLOW_KEY, JSON.stringify(activeFlow));
      } else {
        window.localStorage.removeItem(ACTIVE_FLOW_KEY);
      }
    } catch {
      // Storage may be unavailable; in-memory state still works.
    }
  }, [activeFlow]);

  const setActiveFlow = useCallback((flow: ActiveFlow | null) => {
    setActiveFlowState(flow);
  }, []);

  const updateActiveFlow = useCallback((patch: Partial<ActiveFlow>) => {
    setActiveFlowState((prev) => (prev ? { ...prev, ...patch } : prev));
  }, []);

  const clearActiveFlow = useCallback(() => {
    setActiveFlowState(null);
  }, []);

  const setTab = useCallback((next: Tab) => {
    if (next === "overview") {
      navigate({ to: "/dashboard", search: {} });
    } else {
      navigate({ to: "/dashboard/$tab", params: { tab: next }, search: {} });
    }
  }, [navigate]);

  const addNotification = useCallback((title: string, description?: string) => {
    const id = ++notifId.current;
    setNotifications(prev => [{ id, title, description, time: Date.now() }, ...prev].slice(0, 50));
  }, []);

  const clearNotifications = useCallback(() => setNotifications([]), []);

  useEffect(() => {
    if (!activeFlow?.flowId) return;
    const flowId = activeFlow.flowId;
    if (activeFlow.status === "done") {
      setActiveFlowState(null);
      return;
    }
    if (tab === "secure") return;
    if (activeFlow.status === "otp_required") {
      return;
    }
    let alive = true;
    let timer: number | undefined;
    const tick = async () => {
      try {
        const res = await fetch(`/api/secure/recovery-flow/${flowId}`, {
          headers: authHeaders(),
        });
        if (!alive) return;
        if (!res.ok) {
          if (res.status >= 500 || res.status === 429) {
            setActiveFlowState((prev) =>
              prev && prev.flowId === flowId
                ? { ...prev, step: "Server busy — retrying…" }
                : prev,
            );
            timer = window.setTimeout(tick, 2500);
            return;
          }
          const err = await res.json().catch(() => null);
          const detail = err?.detail || "Securing flow expired.";
          setActiveFlowState(null);
          toast.error(detail);
          addNotification("Secure flow ended", detail);
          notifySecureResult(false, "Secure failed", detail);
          return;
        }
        const data = await res.json();
        if (!alive) return;
        if (data.status === "done") {
          const mc = data.summary?.mc_name || data.mc_name;
          const detail =
            data.detail ||
            (data.ok
              ? `Secured successfully${mc ? ` — ${mc}` : ""}.`
              : "Failed to secure account.");
          setActiveFlowState(null);
          if (data.cancelled) {
            toast("Secure cancelled", { description: detail });
            addNotification("Secure cancelled", detail);
          } else if (data.ok) {
            const title = `Secure complete${mc ? ` — ${mc}` : ""}`;
            toast.success(`Secured successfully${mc ? ` — ${mc}` : ""}`);
            addNotification("Secure complete", mc || detail);
            notifySecureResult(true, title, detail);
          } else {
            toast.error("Secure failed", { description: detail });
            addNotification("Secure failed", detail);
            notifySecureResult(false, "Secure failed", detail);
          }
          return;
        }
        if (data.status === "otp_required" && !otpAlertedRef.current.has(flowId)) {
          otpAlertedRef.current.add(flowId);
          notifyOtpPrompt(data.email || undefined);
        }
        setActiveFlowState((prev) =>
          prev && prev.flowId === flowId
            ? {
                ...prev,
                step: data.step || prev.step,
                steps: Array.isArray(data.steps) ? data.steps : prev.steps,
                status:
                  data.status === "otp_required" ? "otp_required" : "pending",
                otpEmail: data.email || prev.otpEmail,
                credentials: data.credentials ?? prev.credentials,
              }
            : prev,
        );
        timer = window.setTimeout(tick, 1200);
      } catch {
        if (alive) {
          setActiveFlowState((prev) =>
            prev && prev.flowId === flowId
              ? { ...prev, step: "Connection lost — waiting to reconnect…" }
              : prev,
          );
          timer = window.setTimeout(tick, 2500);
        }
      }
    };
    timer = window.setTimeout(tick, 500);
    return () => {
      alive = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [
    activeFlow?.flowId,
    activeFlow?.status,
    tab,
    addNotification,
  ]);

  const cancelActiveFlow = useCallback(async () => {
    if (!activeFlow?.flowId || cancellingFlow) return;
    setCancellingFlow(true);
    try {
      const res = await fetch(
        `/api/secure/recovery-flow/${activeFlow.flowId}/cancel`,
        { method: "POST", headers: authHeaders() },
      );
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.detail || "Failed to cancel secure flow.");
      }
      const detail =
        data?.detail || "Cancelled by you. Steps already applied remain.";
      setActiveFlowState(null);
      toast("Secure cancelled", { description: detail });
      addNotification("Secure cancelled", detail);
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to cancel secure flow.",
      );
    } finally {
      setCancellingFlow(false);
    }
  }, [activeFlow, cancellingFlow, addNotification]);

  if (isAuthenticated === false) {
    navigate({ to: "/" });
    return null;
  }

  if (isAuthenticated === null) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <div className="h-8 w-8 animate-spin rounded-full border-2 border-[--primary] border-t-transparent" />
      </div>
    );
  }

  const showFlowBanner = !!activeFlow && tab !== "secure";

  return (
    <NotificationContext.Provider value={{ notifications, addNotification, clearNotifications }}>
      <ActiveFlowContext.Provider
        value={{ activeFlow, setActiveFlow, updateActiveFlow, clearActiveFlow }}
      >
        <div className="min-h-screen">
          <div className="flex min-h-screen">
            <Sidebar tab={tab} setTab={setTab} />
            <div className="flex min-w-0 flex-1 flex-col">
              <Topbar />
              <main className="flex-1 overflow-y-auto p-6 lg:p-8 flex flex-col animate-in fade-in duration-300">
                {tab === "overview" && <Overview />}
                {tab === "accounts" && <Accounts />}
                {tab === "accounts-autobuy" && <AutobuyAccounts />}
                {tab === "emails" && <EmailsPanel />}
                {tab === "bot" && <BotConfigPanel />}
                {tab === "proxy" && <ProxyPanel />}
                {tab === "secure" && <Secure />}
                {tab === "settings" && <SettingsPanel />}
              </main>
            </div>
          </div>
          {showFlowBanner && activeFlow && (
            <div className="fixed bottom-5 right-5 z-[110] w-[min(380px,calc(100vw-2rem))] rounded-lg border border-[--primary]/40 bg-card p-4 shadow-xl">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-md border border-[--primary]/30 bg-[--primary]/10 text-[--primary]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-semibold text-foreground">
                    {activeFlow.status === "otp_required"
                      ? "OTP needed to continue securing"
                      : "Secure in progress"}
                  </p>
                  <p className="mt-0.5 truncate text-xs text-muted-foreground">
                    {activeFlow.title}
                    {activeFlow.email ? ` — ${activeFlow.email}` : ""}
                  </p>
                  <p className="mt-1 line-clamp-2 text-xs text-foreground/80">
                    {activeFlow.step || "Working…"}
                  </p>
                </div>
              </div>
              <div className="mt-3 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setTab("secure")}
                  className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-semibold text-primary-foreground transition-colors hover:bg-primary/90"
                >
                  Jump to flow
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={cancelActiveFlow}
                  disabled={cancellingFlow}
                  className="inline-flex h-8 items-center gap-1.5 rounded-md border border-destructive/50 bg-destructive/10 px-3 text-xs font-semibold text-destructive-foreground transition-colors hover:bg-destructive/20 disabled:opacity-60"
                >
                  {cancellingFlow ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5" />
                  )}
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      </ActiveFlowContext.Provider>
    </NotificationContext.Provider>
  );
}
