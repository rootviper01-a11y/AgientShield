import type { Metadata } from "next";
import { PoliciesPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Security policies" };
export default function Page() {
  return <PoliciesPage />;
}
