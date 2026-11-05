/**
 * Login page — (auth) route group, no dashboard layout applied.
 *
 * Security rules implemented here:
 * - Credentials are POSTed to the backend (never stored in client state)
 * - Session cookie is HttpOnly — JavaScript cannot read it
 * - On success, browser redirects to dashboard
 * - Error messages are generic — never expose "email not found" vs "wrong password"
 */

"use client";

import { useState, FormEvent } from "react";
import { useRouter } from "next/navigation";
import { auth, ApiClientError } from "@/lib/api-client";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      await auth.login(email, password);
      router.push("/overview");
      router.refresh();
    } catch (err) {
      if (err instanceof ApiClientError) {
        // Generic message — do NOT differentiate "wrong email" from "wrong password"
        setError(
          err.status === 429
            ? "Too many sign-in attempts. Wait a minute and try again."
            : "Invalid credentials. Please try again.",
        );
      } else {
        setError("Unable to connect to the server. Please try again.");
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-white md:grid md:grid-cols-2">
      <section className="relative hidden min-h-screen flex-col justify-between overflow-hidden bg-[#101b2d] p-12 text-white md:flex xl:p-16">
        <div className="absolute -right-28 -top-24 size-[430px] rounded-full border border-cyan-200/[0.08]" />
        <div className="absolute -right-8 -top-4 size-[290px] rounded-full border border-cyan-200/[0.08]" />
        <div className="absolute -bottom-32 -left-20 size-[420px] rounded-full border border-white/[0.06]" />
        <div className="relative flex items-center gap-3">
          <div className="grid size-10 place-items-center rounded-xl bg-cyan-300 text-[#101b2d]">
            <svg className="size-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2.2}
                d="M12 3l8 3v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-3z"
              />
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2.2}
                d="M9 12l2 2 4-4"
              />
            </svg>
          </div>
          <div>
            <h1 className="text-base font-bold tracking-wide">AgentShield</h1>
            <p className="mt-0.5 text-[10px] uppercase tracking-[.18em] text-slate-400">
              Control plane
            </p>
          </div>
        </div>
        <div className="relative max-w-xl">
          <span className="inline-flex items-center gap-2 rounded-full border border-cyan-300/20 bg-cyan-300/[0.07] px-3 py-1.5 text-[10px] font-semibold uppercase tracking-[.14em] text-cyan-200">
            <span className="size-1.5 rounded-full bg-cyan-300" />
            Runtime access governance
          </span>
          <h2 className="mt-6 text-4xl font-semibold leading-[1.12] tracking-[-.04em] xl:text-5xl">
            Put a policy layer between agents and your systems.
          </h2>
          <p className="mt-5 max-w-lg text-sm leading-7 text-slate-400">
            A security operations workspace for agent identities, authorization decisions, approvals
            and audit records.
          </p>
          <div className="mt-9 space-y-3 text-xs text-slate-300">
            <div className="flex items-center gap-3">
              <span className="grid size-7 place-items-center rounded-lg bg-white/[0.06] text-cyan-200">
                01
              </span>
              Observe agent access from live API records
            </div>
            <div className="flex items-center gap-3">
              <span className="grid size-7 place-items-center rounded-lg bg-white/[0.06] text-cyan-200">
                02
              </span>
              Review policy outcomes and approval requests
            </div>
            <div className="flex items-center gap-3">
              <span className="grid size-7 place-items-center rounded-lg bg-white/[0.06] text-cyan-200">
                03
              </span>
              Keep decisions auditable and server-enforced
            </div>
          </div>
        </div>
        <div className="relative flex items-center justify-between border-t border-white/[0.08] pt-5 text-[10px] text-slate-500">
          <span>AI Agent Permission Firewall</span>
          <span className="flex items-center gap-2">
            <span className="size-1.5 rounded-full bg-emerald-400" />
            Session-backed authentication
          </span>
        </div>
      </section>
      <section className="flex min-h-screen flex-col items-center justify-center bg-[#f6f8fb] px-5 py-12 sm:px-10">
        <div className="w-full max-w-[390px]">
          <div className="mb-7 flex items-center gap-3 md:hidden">
            <div className="grid size-10 place-items-center rounded-xl bg-[#101b2d] text-cyan-300">
              <svg className="size-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2.2}
                  d="M12 3l8 3v5c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-3z"
                />
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2.2}
                  d="M9 12l2 2 4-4"
                />
              </svg>
            </div>
            <div>
              <h1 className="text-base font-bold text-slate-900">AgentShield</h1>
              <p className="mt-0.5 text-[10px] uppercase tracking-[.16em] text-slate-400">
                Control plane
              </p>
            </div>
          </div>
          <div className="mb-6">
            <div className="text-[10px] font-bold uppercase tracking-[.16em] text-cyan-700">
              Secure access
            </div>
            <h2 className="mt-2 text-[26px] font-bold tracking-[-.035em] text-slate-900">
              Sign in to your account
            </h2>
            <p className="mt-2 text-sm text-slate-500">
              Use your AgentShield operator credentials.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_14px_40px_rgba(15,23,42,.06)] sm:p-8">
            {error && (
              <div
                role="alert"
                className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700"
              >
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="email"
                  className="mb-1 block text-[11px] font-semibold text-slate-700"
                >
                  Email address
                </label>
                <input
                  id="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="h-11 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm outline-none transition placeholder:text-slate-400 focus:border-cyan-600 focus:ring-2 focus:ring-cyan-500/10"
                  placeholder="you@company.com"
                />
              </div>

              <div>
                <label
                  htmlFor="password"
                  className="mb-1 block text-[11px] font-semibold text-slate-700"
                >
                  Password
                </label>
                <input
                  id="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="h-11 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm outline-none transition focus:border-cyan-600 focus:ring-2 focus:ring-cyan-500/10"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="mt-2 h-11 w-full rounded-lg bg-[#10253c] px-4 text-sm font-semibold text-white transition hover:bg-[#1b3855] focus:outline-none focus:ring-2 focus:ring-cyan-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading ? "Signing in…" : "Sign in"}
              </button>
            </form>
          </div>
          <p className="mt-5 text-center text-[10px] leading-5 text-slate-400">
            Session and permissions are verified by the AgentShield API.
            <br />
            Your password is never stored in this browser.
          </p>
        </div>
      </section>
    </div>
  );
}
