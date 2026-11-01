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

const BACKEND_URL =
  process.env.AGENTSHIELD_BACKEND_URL ?? process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

async function getSessionUser() {
  // Server-side session check — cookie is HttpOnly so only the server can read it
  const cookieStore = await cookies();
  const sessionCookie = cookieStore.get("agentshield_session");

  if (!sessionCookie?.value) {
    return null;
  }

  try {
    const res = await fetch(`${BACKEND_URL}/auth/me`, {
      headers: {
        Cookie: `agentshield_session=${sessionCookie.value}`,
      },
      cache: "no-store", // Always fresh session check
    });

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

  return (
    <div className="flex h-screen bg-gray-50">
      {/* Sidebar */}
      <aside className="w-64 bg-white border-r border-gray-200 flex flex-col">
        <div className="p-6 border-b border-gray-200">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded-lg bg-brand-600 flex items-center justify-center">
              <svg
                className="w-4 h-4 text-white"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"
                />
              </svg>
            </div>
            <span className="font-semibold text-gray-900">AgentShield</span>
          </div>
        </div>

        <nav className="flex-1 p-4 space-y-1">
          {[
            { href: "/agents", label: "Agents", icon: "🤖" },
            { href: "/tools", label: "Tools", icon: "🔧" },
            { href: "/policies", label: "Policies", icon: "📋" },
            { href: "/approvals", label: "Approvals", icon: "⏳" },
            { href: "/audit-log", label: "Audit Log", icon: "📜" },
            { href: "/settings", label: "Settings", icon: "⚙️" },
          ].map(({ href, label, icon }) => (
            <a
              key={href}
              href={href}
              className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-gray-600 hover:bg-gray-100 hover:text-gray-900 transition-colors"
            >
              <span>{icon}</span>
              <span>{label}</span>
            </a>
          ))}
        </nav>

        <div className="p-4 border-t border-gray-200">
          <div className="text-xs text-gray-500 truncate">{user.email}</div>
          <div className="text-xs text-gray-400">{user.roles?.join(", ")}</div>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-auto">{children}</main>
    </div>
  );
}
