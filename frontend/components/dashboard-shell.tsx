"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCheck,
  ChevronDown,
  ClipboardList,
  Fingerprint,
  Github,
  LayoutDashboard,
  LockKeyhole,
  LogOut,
  Menu,
  Settings2,
  Shield,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import { auth, type User, type PermissionGrant } from "@/lib/api-client";

const navigation = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard, group: "Workspace" },
  {
    href: "/agents",
    label: "Registered agents",
    icon: Fingerprint,
    group: "Workspace",
    permission: ["agents", "read"],
  },
  {
    href: "/tools",
    label: "Tools",
    icon: Wrench,
    group: "Workspace",
    permission: ["tools", "read"],
  },
  {
    href: "/policies",
    label: "Security policies",
    icon: ShieldCheck,
    group: "Workspace",
    permission: ["policies", "read"],
  },
  {
    href: "/authorization-events",
    label: "Authorization events",
    icon: Activity,
    group: "Monitor",
    permission: ["audit_log", "read"],
  },
  {
    href: "/approvals",
    label: "Approval queue",
    icon: CheckCheck,
    group: "Monitor",
    permission: ["approvals", "read"],
  },
  {
    href: "/threat-signals",
    label: "Threat signals",
    icon: AlertTriangle,
    group: "Monitor",
    permission: ["audit_log", "read"],
  },
  {
    href: "/audit-log",
    label: "Audit logs",
    icon: ClipboardList,
    group: "Monitor",
    permission: ["audit_log", "read"],
  },
  {
    href: "/integrations",
    label: "GitHub integration",
    icon: Github,
    group: "System",
    permission: ["integrations", "read"],
  },
  { href: "/settings", label: "Settings", icon: Settings2, group: "System" },
] as const;

type ShellUser = Pick<User, "email" | "full_name" | "roles">;

export default function DashboardShell({
  user,
  children,
}: {
  user: ShellUser;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [permissions, setPermissions] = useState<PermissionGrant[] | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    let active = true;
    auth
      .permissions()
      .then((items) => {
        if (active) setPermissions(items);
      })
      .catch(() => {
        if (active) setPermissions([]);
      });
    return () => {
      active = false;
    };
  }, []);

  const canSee = (entry: (typeof navigation)[number]) => {
    if (!("permission" in entry)) return true;
    if (user.roles.includes("super_admin")) return true;
    return (
      permissions?.some(
        ([resource, action]) => resource === entry.permission[0] && action === entry.permission[1],
      ) ?? false
    );
  };
  const visibleNavigation = navigation.filter(canSee);
  const initials = (user.full_name || user.email)
    .split(/[ @._-]/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("");

  async function signOut() {
    setSigningOut(true);
    try {
      await auth.logout();
      router.replace("/login");
      router.refresh();
    } catch {
      setSigningOut(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#f6f8fb] text-slate-900 lg:flex">
      {menuOpen && (
        <button
          aria-label="Close navigation"
          onClick={() => setMenuOpen(false)}
          className="fixed inset-0 z-30 bg-slate-950/40 lg:hidden"
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[264px] flex-col border-r border-white/10 bg-[#101b2d] text-slate-300 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${menuOpen ? "translate-x-0" : "-translate-x-full"}`}
      >
        <div className="flex h-[76px] items-center gap-3 border-b border-white/[0.08] px-6">
          <div className="grid size-9 place-items-center rounded-xl bg-cyan-400 text-[#0d1a2c]">
            <Shield size={20} strokeWidth={2.5} />
          </div>
          <div>
            <div className="text-[15px] font-bold tracking-wide text-white">AgentShield</div>
            <div className="mt-0.5 text-[10px] uppercase tracking-[.19em] text-slate-500">
              Control plane
            </div>
          </div>
          <button
            aria-label="Close navigation"
            onClick={() => setMenuOpen(false)}
            className="ml-auto rounded p-1 text-slate-400 lg:hidden"
          >
            <X size={18} />
          </button>
        </div>
        <nav
          aria-label="Main navigation"
          className="scrollbar-none flex-1 overflow-y-auto px-3 py-5"
        >
          {(["Workspace", "Monitor", "System"] as const).map((group) => {
            const items = visibleNavigation.filter((item) => item.group === group);
            if (!items.length) return null;
            return (
              <div key={group} className="mb-6">
                <div className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-[.17em] text-slate-500">
                  {group}
                </div>
                <div className="space-y-1">
                  {items.map(({ href, label, icon: Icon }) => {
                    const active =
                      pathname === href ||
                      (href !== "/overview" && pathname.startsWith(`${href}/`));
                    return (
                      <Link
                        key={href}
                        href={href}
                        onClick={() => setMenuOpen(false)}
                        aria-current={active ? "page" : undefined}
                        className={`group flex items-center gap-3 rounded-lg px-3 py-[10px] text-[13px] font-medium transition ${active ? "bg-cyan-400/10 text-cyan-300 ring-1 ring-inset ring-cyan-300/10" : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-100"}`}
                      >
                        <Icon size={17} strokeWidth={1.8} />
                        <span>{label}</span>
                        {href === "/approvals" && (
                          <span className="ml-auto rounded-full bg-amber-400/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                            Queue
                          </span>
                        )}
                      </Link>
                    );
                  })}
                </div>
              </div>
            );
          })}
          <div className="mx-3 mt-5 rounded-xl border border-white/[0.08] bg-white/[0.035] p-3.5">
            <div className="flex items-center gap-2 text-[11px] font-semibold text-slate-300">
              <LockKeyhole size={13} className="text-cyan-300" /> Gateway status
            </div>
            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Enforcement status is reported by the gateway API.
            </p>
            <Link
              href="/overview"
              className="mt-2 inline-flex items-center gap-1 text-[10px] font-medium text-cyan-300"
            >
              View system health <ArrowUpRight size={12} />
            </Link>
          </div>
        </nav>
        <div className="border-t border-white/[0.08] p-3">
          <div className="flex items-center gap-3 rounded-xl px-2 py-2">
            <div className="grid size-9 shrink-0 place-items-center rounded-full bg-gradient-to-br from-cyan-300 to-blue-500 text-xs font-bold text-slate-950">
              {initials || "U"}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-semibold text-slate-100">
                {user.full_name || user.email}
              </div>
              <div className="mt-0.5 truncate text-[10px] text-slate-500">
                {user.roles.join(", ") || "No assigned role"}
              </div>
            </div>
            <button
              title="Sign out"
              aria-label="Sign out"
              disabled={signingOut}
              onClick={signOut}
              className="rounded-lg p-2 text-slate-500 hover:bg-white/5 hover:text-white disabled:opacity-50"
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="min-w-0 flex-1">
        <header className="sticky top-0 z-20 flex h-[68px] items-center gap-3 border-b border-slate-200/80 bg-white/90 px-4 backdrop-blur md:px-7">
          <button
            aria-label="Open navigation"
            onClick={() => setMenuOpen(true)}
            className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 lg:hidden"
          >
            <Menu size={19} />
          </button>
          <div className="hidden items-center gap-2 text-xs text-slate-400 sm:flex">
            <span>AgentShield</span>
            <span>/</span>
            <span className="font-medium text-slate-600">
              {navigation.find((item) => item.href === pathname)?.label || "Operations"}
            </span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <div className="hidden items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3 py-1.5 text-[10px] font-medium text-slate-500 sm:flex">
              <LockKeyhole size={12} className="text-emerald-600" /> Server-verified access
            </div>
            <button className="hidden items-center gap-2 rounded-lg px-2 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100 sm:flex">
              <span className="grid size-6 place-items-center rounded-full bg-slate-900 text-[9px] font-bold text-white">
                {initials || "U"}
              </span>
              <span className="max-w-[110px] truncate">{user.full_name || user.email}</span>
              <ChevronDown size={13} className="text-slate-400" />
            </button>
          </div>
        </header>
        <main id="main-content" className="mx-auto w-full max-w-[1600px] p-4 pb-12 md:p-7 lg:p-9">
          {children}
        </main>
        <footer className="px-7 pb-5 text-center text-[10px] text-slate-400">
          AgentShield · Security decisions are enforced by the backend gateway
        </footer>
      </div>
    </div>
  );
}
