import type { Metadata } from "next";
import { ApprovalsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Approval queue" };
export default function Page() {
  return <ApprovalsPage />;
}
