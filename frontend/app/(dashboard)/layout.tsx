/**
 * Dashboard layout — auth-gated server component.
 *
 * Security: session validation happens SERVER-SIDE here.
 * If the user has no valid session, they are redirected to /login.
 * The frontend NEVER decides whether a user is authorized —
 * it only reflects the server's decision.
 */

import { redirect } from "next/navigation";
import { cookies } from "next/headers";
import DashboardShell from "@/components/dashboard-shell";

async function getSessionUser() {
  // Server-side session check — cookie is HttpOnly so only the server can read it
  const cookieStore = await cookies();
  const sessionCookie = cookieStore.get("agentshield_session");

  if (!sessionCookie?.value) {
    return null;
  }

  try {
    const res = await fetch(
      `${process.env.INTERNAL_API_URL ?? process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"}/auth/me`,
      {
        headers: {
          Cookie: `agentshield_session=${sessionCookie.value}`,
        },
        cache: "no-store", // Always fresh session check
      },
    );

    if (!res.ok) return null;
    const data = await res.json();
    return data.data ?? data;
  } catch {
    return null;
  }
}

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const user = await getSessionUser();

  if (!user) {
    redirect("/login");
  }

  return <DashboardShell user={user}>{children}</DashboardShell>;
}
