import type { Metadata } from "next";
import { AuthorizationEventsPage } from "@/components/operations-pages";
export const metadata: Metadata = { title: "Authorization events" };
export default function Page() {
  return <AuthorizationEventsPage />;
}
