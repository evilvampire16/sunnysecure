import { createContext, useContext } from "react";
import { getAuthToken } from "@/lib/auth";

export type Notification = { id: number; title: string; description?: string; time: number };

export type Tab = "overview" | "accounts" | "accounts-autobuy" | "secure" | "emails" | "bot" | "proxy" | "settings";

export const NotificationContext = createContext<{
  notifications: Notification[];
  addNotification: (title: string, description?: string) => void;
  clearNotifications: () => void;
}>({ notifications: [], addNotification: () => {}, clearNotifications: () => {} });

export function useNotifications() {
  return useContext(NotificationContext);
}

export type ActiveFlow = {
  flowId: string;
  kind: "secure";
  tab: Tab;
  methodId?: string;
  title: string;
  email?: string;
  step?: string;
  steps?: string[];
  status?: "pending" | "otp_required" | "done";
  otpEmail?: string;
  credentials?: {
    security_email?: string;
    password?: string;
    recovery_code?: string;
    auth_secret?: string | null;
  } | null;
  createdAt: number;
};

export const ActiveFlowContext = createContext<{
  activeFlow: ActiveFlow | null;
  setActiveFlow: (flow: ActiveFlow | null) => void;
  updateActiveFlow: (patch: Partial<ActiveFlow>) => void;
  clearActiveFlow: () => void;
}>({
  activeFlow: null,
  setActiveFlow: () => {},
  updateActiveFlow: () => {},
  clearActiveFlow: () => {},
});

export function useActiveFlow() {
  return useContext(ActiveFlowContext);
}

export function authHeaders(): HeadersInit {
  const token = getAuthToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}
