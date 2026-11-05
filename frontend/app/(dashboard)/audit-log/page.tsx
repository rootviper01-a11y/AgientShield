import type { Metadata } from "next";
import { AuditLogPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Audit logs" };
export default function Page() {
  return <AuditLogPage />;
}
