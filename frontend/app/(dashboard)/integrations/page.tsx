import type { Metadata } from "next";
import { IntegrationsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "GitHub integration" };
export default function Page() {
  return <IntegrationsPage />;
}