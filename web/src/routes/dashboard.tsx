import { createFileRoute } from "@tanstack/react-router";
import { DashboardShell } from "@/components/dashboard/DashboardShell";

export const Route = createFileRoute("/dashboard")({
  head: () => ({
    meta: [
      { title: "Dashboard" },
      { name: "description", content: "Manage your secured accounts." },
    ],
  }),
  component: DashboardPage,
});

function DashboardPage() {
  return <DashboardShell tab="overview" />;
}
