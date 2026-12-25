import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { DashboardShell } from "@/components/dashboard/DashboardShell";
import type { Tab } from "@/components/dashboard/context";

const VALID_TABS: Tab[] = [
  "overview",
  "accounts",
  "accounts-autobuy",
  "emails",
  "secure",
  "proxy",
  "bot",
  "settings",
];

export const Route = createFileRoute("/dashboard_/$tab")({
  head: () => ({
    meta: [
      { title: "Dashboard" },
      { name: "description", content: "Manage your secured accounts." },
    ],
  }),
  component: DashboardTabPage,
});

function DashboardTabPage() {
  const { tab } = Route.useParams();
  const navigate = useNavigate();
  const valid = VALID_TABS.includes(tab as Tab);

  useEffect(() => {
    if (!valid) navigate({ to: "/dashboard", replace: true });
  }, [valid, navigate]);

  return <DashboardShell tab={valid ? (tab as Tab) : "overview"} />;
}
