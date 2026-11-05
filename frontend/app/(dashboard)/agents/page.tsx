import type { Metadata } from "next";
import { AgentsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Registered agents" };
export default function Page() {
  return <AgentsPage />;
}
