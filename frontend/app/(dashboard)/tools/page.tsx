import type { Metadata } from "next";
import { ToolsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Tools" };
export default function Page() {
  return <ToolsPage />;
}
