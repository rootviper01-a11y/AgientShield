import type { Metadata } from "next";
import { ThreatSignalsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Threat signals" };
export default function Page() {
  return <ThreatSignalsPage />;
}
