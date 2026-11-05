"use client";

import {
  AlertCircle,
  Check,
  ChevronLeft,
  ChevronRight,
  Inbox,
  LoaderCircle,
  Search,
  ShieldAlert,
} from "lucide-react";
import type { ComponentType, ReactNode } from "react";

export function PageTitle({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow?: string;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="mb-7 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
      <div>
        <div className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[.17em] text-cyan-700">
          {eyebrow && (
            <>
              <span>{eyebrow}</span>
              <span className="text-slate-300">/</span>
            </>
          )}
          <span className="text-slate-400">Security operations</span>
        </div>
        <h1 className="text-[26px] font-bold tracking-[-.035em] text-slate-900 sm:text-[30px]">
          {title}
        </h1>
        <p className="mt-1.5 max-w-2xl text-[13px] leading-6 text-slate-500">{description}</p>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function Panel({
  title,
  description,
  action,
  children,
  className = "",
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-[0_1px_2px_rgba(15,23,42,.035)] ${className}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
        {(title || description) && (
          <div>
            {title && <h2 className="text-[13px] font-semibold text-slate-800">{title}</h2>}
            {description && <p className="mt-1 text-[11px] text-slate-400">{description}</p>}
          </div>
        )}
        {action}
      </div>
      {children}
    </section>
  );
}

export function MetricCard({
  label,
  value,
  detail,
  icon: Icon,
  tone = "cyan",
}: {
  label: string;
  value: string | number;
  detail: string;
  icon: ComponentType<{ size?: number; className?: string }>;
  tone?: "cyan" | "red" | "amber" | "blue";
}) {
  const tones = {
    cyan: "bg-cyan-50 text-cyan-700 ring-cyan-100",
    red: "bg-rose-50 text-rose-700 ring-rose-100",
    amber: "bg-amber-50 text-amber-700 ring-amber-100",
    blue: "bg-blue-50 text-blue-700 ring-blue-100",
  };
  return (
    <div className="rounded-xl border border-slate-200/80 bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,.035)] sm:p-5">
      <div className="flex items-start justify-between gap-2">
        <p className="text-[11px] font-semibold uppercase tracking-[.1em] text-slate-500">
          {label}
        </p>
        <span className={`grid size-8 place-items-center rounded-lg ring-1 ${tones[tone]}`}>
          <Icon size={16} />
        </span>
      </div>
      <div className="mt-3 text-[27px] font-bold tracking-tight text-slate-900">{value}</div>
      <p className="mt-1 text-[11px] text-slate-400">{detail}</p>
    </div>
  );
}

export function StatusPill({ value }: { value: string }) {
  const normalized = value.toUpperCase();
  const style =
    normalized === "ALLOW" ||
    normalized === "APPROVED" ||
    normalized === "ACTIVE" ||
    normalized === "SUCCEEDED"
      ? "bg-emerald-50 text-emerald-700 ring-emerald-600/10"
      : normalized === "DENY" ||
          normalized === "REJECTED" ||
          normalized === "CRITICAL" ||
          normalized === "SUSPENDED" ||
          normalized === "FAILED"
        ? "bg-rose-50 text-rose-700 ring-rose-600/10"
        : normalized === "PENDING_APPROVAL" ||
            normalized === "PENDING" ||
            normalized === "HIGH" ||
            normalized === "RUNNING"
          ? "bg-amber-50 text-amber-700 ring-amber-600/10"
          : normalized === "MEDIUM"
            ? "bg-orange-50 text-orange-700 ring-orange-600/10"
            : "bg-slate-100 text-slate-600 ring-slate-500/10";
  const icon =
    normalized === "ALLOW" || normalized === "APPROVED" ? (
      <Check size={11} />
    ) : normalized === "DENY" || normalized === "CRITICAL" ? (
      <ShieldAlert size={11} />
    ) : null;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[10px] font-bold tracking-wide ring-1 ring-inset ${style}`}
    >
      {icon}
      {value.replaceAll("_", " ")}
    </span>
  );
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  emptyTitle = "No records found",
  emptyDescription = "There are no records to display for this view.",
}: {
  columns: { key: string; label: string; render: (row: T) => ReactNode; className?: string }[];
  rows: T[];
  rowKey: (row: T) => string;
  emptyTitle?: string;
  emptyDescription?: string;
}) {
  if (!rows.length)
    return (
      <div className="border-t border-slate-100">
        <EmptyState title={emptyTitle} description={emptyDescription} />
      </div>
    );
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[650px] text-left">
        <thead>
          <tr className="border-y border-slate-100 bg-slate-50/70">
            {columns.map((column) => (
              <th
                key={column.key}
                scope="col"
                className={`px-5 py-3 text-[9px] font-bold uppercase tracking-[.13em] text-slate-400 ${column.className || ""}`}
              >
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="transition hover:bg-slate-50/70">
              {columns.map((column) => (
                <td
                  key={column.key}
                  className={`px-5 py-3.5 text-[12px] text-slate-600 ${column.className || ""}`}
                >
                  {column.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SearchField({
  value,
  onChange,
  placeholder = "Search records",
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <label className="relative block w-full sm:w-[260px]">
      <span className="sr-only">{placeholder}</span>
      <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
      <input
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        className="h-9 w-full rounded-lg border border-slate-200 bg-white pl-9 pr-3 text-xs outline-none transition placeholder:text-slate-400 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/10"
      />
    </label>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const end = Math.min(page * pageSize, total);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 px-5 py-3">
      <p className="text-[11px] text-slate-400">
        Showing{" "}
        <span className="font-semibold text-slate-600">
          {start}–{end}
        </span>{" "}
        of <span className="font-semibold text-slate-600">{total}</span>
      </p>
      <div className="flex items-center gap-1">
        <button
          aria-label="Previous page"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
          className="grid size-8 place-items-center rounded-lg border border-slate-200 text-slate-500 hover:bg-slate-50 disabled:opacity-40"
        >
          <ChevronLeft size={15} />
        </button>
        <span aria-live="polite" className="px-2 text-[11px] text-slate-500">
          Page {page} of {pages}
        </span>
        <button
          aria-label="Next page"
          disabled={page >= pages}
          onClick={() => onPage(page + 1)}
          className="grid size-8 place-items-center rounded-lg border border-slate-200 text-slate-500 hover:bg-slate-50 disabled:opacity-40"
        >
          <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}

export function LoadingState({ label = "Loading records" }: { label?: string }) {
  return (
    <div
      role="status"
      className="flex min-h-52 flex-col items-center justify-center gap-3 text-slate-400"
    >
      <LoaderCircle size={22} className="animate-spin text-cyan-600" />
      <span className="text-xs">{label}…</span>
    </div>
  );
}
export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex min-h-52 flex-col items-center justify-center px-6 py-10 text-center">
      <span className="mb-3 grid size-10 place-items-center rounded-full bg-slate-100 text-slate-400">
        <Inbox size={18} />
      </span>
      <h3 className="text-[13px] font-semibold text-slate-700">{title}</h3>
      <p className="mt-1 max-w-sm text-[11px] leading-5 text-slate-400">{description}</p>
    </div>
  );
}
export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="m-5 flex flex-col items-start gap-3 rounded-xl border border-rose-200 bg-rose-50/70 p-4 sm:flex-row sm:items-center"
    >
      <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-white text-rose-600">
        <AlertCircle size={16} />
      </span>
      <div className="flex-1">
        <p className="text-xs font-semibold text-rose-800">We couldn’t load this data</p>
        <p className="mt-1 text-[11px] text-rose-700">{message}</p>
      </div>
      <button
        onClick={onRetry}
        className="rounded-lg border border-rose-200 bg-white px-3 py-2 text-[11px] font-semibold text-rose-700 hover:bg-rose-50"
      >
        Try again
      </button>
    </div>
  );
}

export function ConfirmDialog({
  title,
  description,
  confirmLabel = "Confirm",
  onCancel,
  onConfirm,
  busy = false,
  danger = false,
  children,
  confirmDisabled = false,
}: {
  title: string;
  description: string;
  confirmLabel?: string;
  onCancel: () => void;
  onConfirm: () => void;
  busy?: boolean;
  danger?: boolean;
  children?: ReactNode;
  confirmDisabled?: boolean;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onCancel();
      }}
    >
      <div
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        aria-describedby="confirm-description"
        className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl"
      >
        <div
          className={`mb-4 grid size-10 place-items-center rounded-xl ${danger ? "bg-rose-50 text-rose-600" : "bg-amber-50 text-amber-700"}`}
        >
          <ShieldAlert size={19} />
        </div>
        <h2 id="confirm-title" className="text-base font-bold text-slate-900">
          {title}
        </h2>
        <p id="confirm-description" className="mt-2 text-sm leading-6 text-slate-500">
          {description}
        </p>
        {children}
        <div className="mt-6 flex justify-end gap-2">
          <button
            onClick={onCancel}
            disabled={busy}
            className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            disabled={busy || confirmDisabled}
            className={`rounded-lg px-4 py-2 text-xs font-semibold text-white disabled:opacity-50 ${danger ? "bg-rose-600 hover:bg-rose-700" : "bg-slate-900 hover:bg-slate-800"}`}
          >
            {busy ? "Working…" : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export const primaryButton =
  "inline-flex h-9 items-center justify-center gap-2 rounded-lg bg-[#10253c] px-3.5 text-[11px] font-semibold text-white shadow-sm transition hover:bg-[#1b3855] disabled:cursor-not-allowed disabled:opacity-50";
export const neutralButton =
  "inline-flex h-9 items-center justify-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 text-[11px] font-semibold text-slate-600 shadow-sm transition hover:bg-slate-50 disabled:opacity-50";
