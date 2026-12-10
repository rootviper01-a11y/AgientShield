"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  Bot,
  CheckCheck,
  CircleDot,
  Clock3,
  FileKey2,
  Fingerprint,
  Github,
  KeyRound,
  Plug,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  TerminalSquare,
  Wrench,
} from "lucide-react";
import {
  agents,
  approvals,
  auditLog,
  auth,
  authorizationEvents,
  github,
  policies,
  threatSignals,
  tools,
  ApiClientError,
  type Agent,
  type ApprovalRequest,
  type AuditEntry,
  type GithubInstallation,
  type GithubRepository,
  type GithubStatus,
  type PageParams,
  type PageResponse,
  type PolicyRecord,
  type SecurityEvent,
  type ToolCallEvent,
  type ToolRecord,
  type CreateToolPayload,
  type User,
  type PermissionGrant,
} from "@/lib/api-client";
import {
  ConfirmDialog,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  PageTitle,
  Pagination,
  Panel,
  SearchField,
  StatusPill,
  neutralButton,
  primaryButton,
} from "@/components/console-ui";

const PAGE_SIZE = 10;
function displayDate(value: string) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(value),
  );
}
function shortId(value: string) {
  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}
function initials(value: string) {
  return value
    .split(/\s+/)
    .map((part) => part[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();
}
function usePermission(resource: string, action: string) {
  const [grants, setGrants] = useState<PermissionGrant[] | null>(null);
  useEffect(() => {
    let alive = true;
    auth
      .permissions()
      .then((data) => {
        if (alive) setGrants(data);
      })
      .catch(() => {
        if (alive) setGrants([]);
      });
    return () => {
      alive = false;
    };
  }, []);
  return grants?.some(([r, p]) => r === resource && p === action) ?? false;
}

function useRemotePage<T>(load: (params: PageParams) => Promise<PageResponse<T>>) {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [result, setResult] = useState<PageResponse<T> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestNumber = useRef(0);
  const refresh = useCallback(() => {
    const currentRequest = ++requestNumber.current;
    setLoading(true);
    setError(null);
    load({ page, page_size: PAGE_SIZE, search: search.trim() || undefined })
      .then((response) => {
        if (requestNumber.current === currentRequest) setResult(response);
      })
      .catch((reason: unknown) => {
        if (requestNumber.current === currentRequest)
          setError(
            reason instanceof ApiClientError
              ? reason.error.message
              : "The API could not be reached. Check the service and try again.",
          );
      })
      .finally(() => {
        if (requestNumber.current === currentRequest) setLoading(false);
      });
  }, [load, page, search]);
  useEffect(() => {
    refresh();
    return () => {
      requestNumber.current += 1;
    };
  }, [refresh]);
  return {
    page,
    setPage,
    search,
    setSearch: (value: string) => {
      setPage(1);
      setSearch(value);
    },
    result,
    loading,
    error,
    refresh,
  };
}

function RemoteTable<T>({
  title,
  description,
  load,
  columns,
  rowKey,
  emptyTitle,
  emptyDescription,
  filters,
  filter,
  onFilter,
  filterOptions,
}: {
  title: string;
  description: string;
  load: (params: PageParams) => Promise<PageResponse<T>>;
  columns: { key: string; label: string; render: (row: T) => ReactNode }[];
  rowKey: (row: T) => string;
  emptyTitle: string;
  emptyDescription: string;
  filters?: boolean;
  filter?: string;
  onFilter?: (value: string) => void;
  filterOptions?: { label: string; value: string }[];
}) {
  const remote = useRemotePage(load);
  return (
    <>
      <PageTitle title={title} description={description} />
      <Panel
        title="Records"
        description={
          remote.result
            ? `${remote.result.meta.total} records returned by the API`
            : "Live records from the AgentShield API"
        }
        action={
          <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
            <SearchField value={remote.search} onChange={remote.setSearch} />
            {filters && (
              <label className="sr-only" htmlFor="decision-filter">
                Filter by outcome
              </label>
            )}
            {filters && (
              <select
                id="decision-filter"
                value={filter}
                onChange={(event) => onFilter?.(event.target.value)}
                className="h-9 rounded-lg border border-slate-200 bg-white px-2.5 text-[11px] text-slate-600 outline-none focus:border-cyan-500"
              >
                <option value="">All outcomes</option>
                {filterOptions?.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            )}
            <button aria-label="Refresh records" onClick={remote.refresh} className={neutralButton}>
              <RefreshCw size={13} />
              Refresh
            </button>
          </div>
        }
      >
        {remote.loading ? (
          <LoadingState />
        ) : remote.error ? (
          <ErrorState message={remote.error} onRetry={remote.refresh} />
        ) : (
          <>
            <DataTable
              columns={columns}
              rows={remote.result?.data || []}
              rowKey={rowKey}
              emptyTitle={emptyTitle}
              emptyDescription={emptyDescription}
            />
            <Pagination
              page={remote.result?.meta.page || remote.page}
              pageSize={remote.result?.meta.page_size || PAGE_SIZE}
              total={remote.result?.meta.total || 0}
              onPage={remote.setPage}
            />
          </>
        )}
      </Panel>
    </>
  );
}

export function AgentsPage() {
  const canCreate = usePermission("agents", "create");
  const canSuspend = usePermission("agents", "suspend");
  const canUpdate = usePermission("agents", "update");
  const canReadTools = usePermission("tools", "read");
  const canManageRegistry = canUpdate && canReadTools;
  const [createOpen, setCreateOpen] = useState(false);
  const [confirm, setConfirm] = useState<Agent | null>(null);
  const [manageAgent, setManageAgent] = useState<Agent | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const remote = useRemotePage(
    useCallback(
      (params: PageParams) =>
        agents.list(params).then((result) => ({
          data: result.items,
          meta: { page: result.page, page_size: result.limit, total: result.total },
        })),
      [],
    ),
  );
  async function toggleAgent() {
    if (!confirm) return;
    setBusy(true);
    try {
      const updated = confirm.is_suspended
        ? await agents.resume(confirm.id)
        : await agents.suspend(confirm.id, "Suspended from the security operations console");
      setConfirm(null);
      setNotice(`${updated.name} ${updated.is_suspended ? "suspended" : "resumed"} successfully.`);
      remote.refresh();
    } catch (error) {
      setNotice(
        error instanceof ApiClientError
          ? error.error.message
          : "The agent action failed. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageTitle
        eyebrow="Identity"
        title="Registered agents"
        description="Review agent identities, ownership and credential status. Sensitive lifecycle actions require confirmation."
        action={
          canCreate ? (
            <button className={primaryButton} onClick={() => setCreateOpen(true)}>
              <Plus size={14} />
              Register agent
            </button>
          ) : undefined
        }
      />
      {notice && (
        <div
          role="status"
          className="mb-4 rounded-lg border border-cyan-100 bg-cyan-50 px-4 py-3 text-xs text-cyan-800"
        >
          {notice}
          <button className="ml-3 font-semibold underline" onClick={() => setNotice("")}>
            Dismiss
          </button>
        </div>
      )}
      <Panel
        title="Agent inventory"
        description={
          remote.result
            ? `${remote.result.meta.total} registered identities`
            : "Current account's registered identities"
        }
        action={
          <div className="flex gap-2">
            <SearchField
              value={remote.search}
              onChange={remote.setSearch}
              placeholder="Search agents"
            />
            <button aria-label="Refresh agents" onClick={remote.refresh} className={neutralButton}>
              <RefreshCw size={13} />
            </button>
          </div>
        }
      >
        {remote.loading ? (
          <LoadingState label="Loading agents" />
        ) : remote.error ? (
          <ErrorState message={remote.error} onRetry={remote.refresh} />
        ) : (
          <>
            <DataTable
              rows={remote.result?.data || []}
              rowKey={(row) => row.id}
              emptyTitle="No agents registered"
              emptyDescription="This account has no registered agents yet. Register an agent to issue a one-time API credential."
              columns={[
                {
                  key: "agent",
                  label: "Agent",
                  render: (row) => (
                    <div className="flex items-center gap-3">
                      <span className="grid size-8 place-items-center rounded-lg bg-cyan-50 text-cyan-700">
                        <Bot size={16} />
                      </span>
                      <span>
                        <span className="block font-semibold text-slate-800">{row.name}</span>
                        <span className="mt-0.5 block max-w-64 truncate text-[10px] text-slate-400">
                          {row.description || "No description provided"}
                        </span>
                      </span>
                    </div>
                  ),
                },
                {
                  key: "id",
                  label: "Identity",
                  render: (row) => (
                    <span className="font-mono text-[10px] text-slate-500">{shortId(row.id)}</span>
                  ),
                },
                {
                  key: "status",
                  label: "Status",
                  render: (row) => (
                    <StatusPill
                      value={row.is_suspended ? "SUSPENDED" : row.is_active ? "ACTIVE" : "INACTIVE"}
                    />
                  ),
                },
                {
                  key: "created",
                  label: "Registered",
                  render: (row) => displayDate(row.created_at),
                },
                {
                  key: "action",
                  label: "Action",
                  render: (row) => (
                    <div className="flex gap-1.5">
                      {canManageRegistry && (
                        <button
                          onClick={() => setManageAgent(row)}
                          className="rounded-md border border-slate-200 px-2 py-1.5 text-[10px] font-semibold text-slate-600"
                        >
                          Manage
                        </button>
                      )}
                      {canSuspend && (
                        <button
                          onClick={() => setConfirm(row)}
                          className="rounded-md border border-slate-200 px-2 py-1.5 text-[10px] font-semibold text-slate-600"
                        >
                          {row.is_suspended ? "Resume" : "Suspend"}
                        </button>
                      )}
                      {!canManageRegistry && !canSuspend && (
                        <span className="text-[10px] text-slate-400">Read only</span>
                      )}
                    </div>
                  ),
                },
              ]}
            />
            <Pagination
              page={remote.result?.meta.page || remote.page}
              pageSize={remote.result?.meta.page_size || PAGE_SIZE}
              total={remote.result?.meta.total || 0}
              onPage={remote.setPage}
            />
          </>
        )}
      </Panel>
      {createOpen && (
        <CreateAgentDialog
          onCancel={() => setCreateOpen(false)}
          onCreated={(agent, key) => {
            setCreateOpen(false);
            setNotice(`Agent “${agent.name}” was created. Copy its one-time key now: ${key}`);
            remote.refresh();
          }}
        />
      )}
      {confirm && (
        <ConfirmDialog
          title={`${confirm.is_suspended ? "Resume" : "Suspend"} ${confirm.name}?`}
          description={
            confirm.is_suspended
              ? "The agent will be able to authenticate and request tool calls again."
              : "This immediately blocks this agent's gateway requests until it is resumed."
          }
          confirmLabel={confirm.is_suspended ? "Resume agent" : "Suspend agent"}
          danger={!confirm.is_suspended}
          busy={busy}
          onCancel={() => setConfirm(null)}
          onConfirm={toggleAgent}
        />
      )}
      {manageAgent && (
        <AgentRegistryDialog
          agent={manageAgent}
          onClose={() => setManageAgent(null)}
          onSaved={(message) => {
            setManageAgent(null);
            setNotice(message);
            remote.refresh();
          }}
        />
      )}
    </>
  );
}

function AgentRegistryDialog({
  agent,
  onClose,
  onSaved,
}: {
  agent: Agent;
  onClose: () => void;
  onSaved: (message: string) => void;
}) {
  const [name, setName] = useState(agent.name);
  const [description, setDescription] = useState(agent.description || "");
  const [metadataText, setMetadataText] = useState(JSON.stringify(agent.metadata || {}, null, 2));
  const [available, setAvailable] = useState<ToolRecord[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [registryLoaded, setRegistryLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    Promise.all([tools.list({ page: 1, page_size: 100 }), agents.registeredTools(agent.id)])
      .then(([all, linked]) => {
        setAvailable(all.data.filter((tool) => tool.is_active));
        setSelected(linked.filter((tool) => tool.is_allowed).map((tool) => tool.id));
        setRegistryLoaded(true);
      })
      .catch((reason) =>
        setError(reason instanceof Error ? reason.message : "Unable to load registry details."),
      );
  }, [agent.id]);
  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const metadata = JSON.parse(metadataText) as Record<string, unknown>;
      if (!metadata || Array.isArray(metadata) || typeof metadata !== "object") {
        throw new Error("Metadata must be a JSON object.");
      }
      await agents.update(agent.id, { name, description, metadata });
      await agents.configureTools(agent.id, selected);
      onSaved(`Registry details for ${name} saved by the backend.`);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : reason instanceof Error
            ? reason.message
            : "Unable to update agent registry.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/45 p-4">
      <form
        onSubmit={save}
        role="dialog"
        aria-modal="true"
        aria-labelledby="manage-agent-title"
        className="max-h-[90vh] w-full max-w-xl overflow-auto rounded-2xl bg-white p-6 shadow-2xl"
      >
        <h2 id="manage-agent-title" className="text-base font-bold">
          Manage agent registry
        </h2>
        <p className="mt-1 text-xs text-slate-500">
          {agent.id} · Tool registration never executes a tool. Select tools here to grant this
          agent explicit access.
        </p>
        <label className="mt-4 block text-xs font-semibold">
          Agent name
          <input
            required
            maxLength={200}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 px-3 text-sm"
          />
        </label>
        <label className="mt-3 block text-xs font-semibold">
          Description
          <textarea
            maxLength={4000}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
          />
        </label>
        <label className="mt-3 block text-xs font-semibold">
          Metadata JSON
          <textarea
            required
            value={metadataText}
            onChange={(e) => setMetadataText(e.target.value)}
            rows={4}
            spellCheck={false}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
          />
        </label>
        <fieldset className="mt-4 rounded-lg border border-slate-200 p-3">
          <legend className="px-1 text-xs font-bold">Explicit tool permissions</legend>
          {available.length ? (
            available.map((tool) => (
              <label key={tool.id} className="flex items-center gap-2 py-1.5 text-xs">
                <input
                  type="checkbox"
                  checked={selected.includes(tool.id)}
                  onChange={(e) =>
                    setSelected((items) =>
                      e.target.checked ? [...items, tool.id] : items.filter((id) => id !== tool.id),
                    )
                  }
                />
                {tool.name}
              </label>
            ))
          ) : (
            <p className="text-xs text-slate-500">No active tools available to associate.</p>
          )}
        </fieldset>
        {error && (
          <p role="alert" className="mt-3 text-xs text-rose-700">
            {error}
          </p>
        )}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" onClick={onClose} className={neutralButton}>
            Cancel
          </button>
          <button disabled={busy || !name.trim() || !registryLoaded} className={primaryButton}>
            {busy ? "Saving…" : "Save registry"}
          </button>
        </div>
      </form>
    </div>
  );
}

function CreateAgentDialog({
  onCancel,
  onCreated,
}: {
  onCancel: () => void;
  onCreated: (agent: Agent, key: string) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const created = await agents.create({ name, description: description || undefined });
      const { api_key, ...agent } = created;
      onCreated(agent, api_key);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : "Agent registration failed. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/45 p-4">
      <form
        onSubmit={submit}
        role="dialog"
        aria-modal="true"
        aria-labelledby="create-agent-title"
        className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-2xl"
      >
        <h2 id="create-agent-title" className="text-base font-bold text-slate-900">
          Register an agent
        </h2>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          A one-time credential will be returned by the API after registration. It will not be
          stored in this browser.
        </p>
        {error && (
          <p role="alert" className="mt-4 rounded-lg bg-rose-50 p-3 text-xs text-rose-700">
            {error}
          </p>
        )}
        <label className="mt-5 block text-xs font-semibold text-slate-700">
          Agent name
          <input
            required
            maxLength={200}
            value={name}
            onChange={(event) => setName(event.target.value)}
            className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 px-3 text-sm outline-none focus:border-cyan-500"
          />
        </label>
        <label className="mt-4 block text-xs font-semibold text-slate-700">
          Description <span className="font-normal text-slate-400">(optional)</span>
          <textarea
            maxLength={1000}
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            rows={3}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm outline-none focus:border-cyan-500"
          />
        </label>
        <div className="mt-6 flex justify-end gap-2">
          <button type="button" onClick={onCancel} className={neutralButton}>
            Cancel
          </button>
          <button disabled={busy || !name.trim()} className={primaryButton}>
            {busy ? "Registering…" : "Register agent"}
          </button>
        </div>
      </form>
    </div>
  );
}

export function ToolsPage() {
  const canCreate = usePermission("tools", "create");
  const canUpdate = usePermission("tools", "update");
  const [createOpen, setCreateOpen] = useState(false);
  const [editTool, setEditTool] = useState<ToolRecord | null>(null);
  const [notice, setNotice] = useState("");
  const [refreshVersion, setRefreshVersion] = useState(0);
  const load = useCallback((params: PageParams) => tools.list(params), []);
  return (
    <>
      <PageTitle
        eyebrow="Registry"
        title="Tools"
        description="Register and inspect tool schemas. Registration makes a definition available; agents still need explicit permission before requesting it."
        action={
          canCreate ? (
            <button className={primaryButton} onClick={() => setCreateOpen(true)}>
              <Plus size={14} /> Register tool
            </button>
          ) : undefined
        }
      />
      {notice && (
        <p
          role="status"
          className="mb-3 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800"
        >
          {notice}
        </p>
      )}
      <RemoteTable<ToolRecord>
        key={refreshVersion}
        title="Tools"
        description="Live tool definitions returned by the backend. Registration does not grant any agent access."
        load={load}
        rowKey={(row) => row.id}
        emptyTitle="No tools registered"
        emptyDescription="No tool definitions were returned by the backend. This is a live empty state, not sample data."
        columns={[
          {
            key: "name",
            label: "Tool",
            render: (row) => (
              <div className="flex items-center gap-3">
                <span className="grid size-8 place-items-center rounded-lg bg-violet-50 text-violet-700">
                  <Wrench size={15} />
                </span>
                <span>
                  <span className="block font-semibold text-slate-800">{row.name}</span>
                  <span className="mt-0.5 block max-w-72 truncate text-[10px] text-slate-400">
                    {row.description || "No description"}
                  </span>
                </span>
              </div>
            ),
          },
          {
            key: "schema",
            label: "Input schema",
            render: (row) => (
              <span className="font-mono text-[10px] text-slate-500">
                {Object.keys(row.schema_json?.properties || {}).length} properties
              </span>
            ),
          },
          {
            key: "active",
            label: "Availability",
            render: (row) => <StatusPill value={row.is_active ? "ACTIVE" : "INACTIVE"} />,
          },
          {
            key: "id",
            label: "Tool ID",
            render: (row) => (
              <span className="font-mono text-[10px] text-slate-400">{shortId(row.id)}</span>
            ),
          },
          {
            key: "manage",
            label: "Manage",
            render: (row) =>
              canUpdate && row.can_update ? (
                <button
                  className="rounded-md border border-slate-200 px-2.5 py-1.5 text-[10px] font-semibold text-slate-600"
                  onClick={() => setEditTool(row)}
                >
                  Edit schema
                </button>
              ) : (
                <span className="text-[10px] text-slate-400">Read only</span>
              ),
          },
        ]}
      />
      {createOpen && (
        <CreateToolDialog
          onCancel={() => setCreateOpen(false)}
          onCreated={(tool) => {
            setCreateOpen(false);
            setNotice(
              `Tool ${tool.name} registered. It has no agent execution grant until explicitly associated.`,
            );
            setRefreshVersion((version) => version + 1);
          }}
        />
      )}
      {editTool && (
        <EditToolDialog
          tool={editTool}
          onCancel={() => setEditTool(null)}
          onSaved={(tool) => {
            setEditTool(null);
            setNotice(`Tool ${tool.name} updated by the backend.`);
            setRefreshVersion((version) => version + 1);
          }}
        />
      )}
    </>
  );
}

function EditToolDialog({
  tool,
  onCancel,
  onSaved,
}: {
  tool: ToolRecord;
  onCancel: () => void;
  onSaved: (tool: ToolRecord) => void;
}) {
  const [description, setDescription] = useState(tool.description || "");
  const [schema, setSchema] = useState(JSON.stringify(tool.schema_json, null, 2));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const schema_json = JSON.parse(schema) as Record<string, unknown>;
      onSaved(await tools.update(tool.id, { description: description || null, schema_json }));
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : reason instanceof SyntaxError
            ? "Schema must be valid JSON."
            : "Tool update failed.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/45 p-4">
      <form
        onSubmit={submit}
        role="dialog"
        aria-modal="true"
        aria-labelledby="edit-tool-title"
        className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-2xl"
      >
        <h2 id="edit-tool-title" className="text-base font-bold">
          Edit {tool.name}
        </h2>
        <label className="mt-4 block text-xs font-semibold">
          Description
          <textarea
            maxLength={4000}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
          />
        </label>
        <label className="mt-3 block text-xs font-semibold">
          Argument JSON Schema
          <textarea
            required
            value={schema}
            onChange={(e) => setSchema(e.target.value)}
            rows={8}
            spellCheck={false}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
          />
        </label>
        {error && (
          <p role="alert" className="mt-3 text-xs text-rose-700">
            {error}
          </p>
        )}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" onClick={onCancel} className={neutralButton}>
            Cancel
          </button>
          <button disabled={busy} className={primaryButton}>
            {busy ? "Saving…" : "Save tool"}
          </button>
        </div>
      </form>
    </div>
  );
}

function CreateToolDialog({
  onCancel,
  onCreated,
}: {
  onCancel: () => void;
  onCreated: (tool: ToolRecord) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [schema, setSchema] = useState('{"type":"object","additionalProperties":false}');
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const parsed = JSON.parse(schema) as CreateToolPayload["schema_json"];
      onCreated(
        await tools.create({ name, description: description || undefined, schema_json: parsed }),
      );
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : reason instanceof SyntaxError
            ? "Schema must be valid JSON."
            : "Tool registration failed.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/45 p-4">
      <form
        onSubmit={submit}
        role="dialog"
        aria-modal="true"
        aria-labelledby="create-tool-title"
        className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-2xl"
      >
        <h2 id="create-tool-title" className="text-base font-bold">
          Register a tool
        </h2>
        <p className="mt-1 text-xs text-slate-500">
          The backend validates the identifier and JSON Schema. Registration alone does not
          authorize execution.
        </p>
        <label className="mt-4 block text-xs font-semibold">
          Tool identifier
          <input
            required
            pattern="[A-Za-z][A-Za-z0-9_.-]*"
            maxLength={200}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 px-3 text-sm"
          />
        </label>
        <label className="mt-3 block text-xs font-semibold">
          Description
          <textarea
            maxLength={4000}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
          />
        </label>
        <label className="mt-3 block text-xs font-semibold">
          Argument JSON Schema
          <textarea
            required
            value={schema}
            onChange={(e) => setSchema(e.target.value)}
            rows={6}
            spellCheck={false}
            className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
          />
        </label>
        {error && (
          <p role="alert" className="mt-3 text-xs text-rose-700">
            {error}
          </p>
        )}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" onClick={onCancel} className={neutralButton}>
            Cancel
          </button>
          <button disabled={busy || !name.trim()} className={primaryButton}>
            {busy ? "Registering…" : "Register tool"}
          </button>
        </div>
      </form>
    </div>
  );
}

export function PoliciesPage() {
  const load = useCallback((params: PageParams) => policies.list(params), []);
  return (
    <>
      <PageTitle
        eyebrow="Enforcement"
        title="Security policies"
        description="Inspect backend policy definitions, scope and effects. Policy evaluation is a backend responsibility; this screen does not simulate or enforce policy locally."
      />
      <div className="mb-4 flex items-start gap-3 rounded-xl border border-blue-100 bg-blue-50/70 p-4">
        <ShieldCheck size={16} className="mt-0.5 shrink-0 text-blue-700" />
        <p className="text-[11px] leading-5 text-blue-800">
          <strong>Policy catalog.</strong> Authoring, immutable versioning, activation, and simulation are
          available through the backend policy API; this screen remains a read-only catalog. Policy evaluation
          and enforcement remain backend responsibilities.
        </p>
      </div>
      <RemoteTable<PolicyRecord>
        title="Policy catalog"
        description="Live policies returned by the backend, ordered by priority"
        load={load}
        rowKey={(row) => row.id}
        emptyTitle="No policies configured"
        emptyDescription="The backend returned no policy records. No default policy count is assumed."
        columns={[
          {
            key: "name",
            label: "Policy",
            render: (row) => (
              <div>
                <span className="font-semibold text-slate-800">{row.name}</span>
                <span className="mt-0.5 block max-w-72 truncate text-[10px] text-slate-400">
                  {row.description || "No description"}
                </span>
              </div>
            ),
          },
          { key: "effect", label: "Effect", render: (row) => <StatusPill value={row.effect} /> },
          {
            key: "type",
            label: "Model",
            render: (row) => (
              <span className="rounded-md bg-slate-100 px-2 py-1 text-[10px] font-semibold text-slate-600">
                {row.type}
              </span>
            ),
          },
          {
            key: "priority",
            label: "Priority",
            render: (row) => (
              <span className="font-mono text-xs text-slate-600">{row.priority}</span>
            ),
          },
          {
            key: "scope",
            label: "Scope",
            render: (row) => (
              <span className="text-[10px] text-slate-500">
                {row.agent_id
                  ? `Agent ${shortId(row.agent_id)}`
                  : row.tool_id
                    ? `Tool ${shortId(row.tool_id)}`
                    : row.role_id
                      ? `Role #${row.role_id}`
                      : "Global"}
              </span>
            ),
          },
          {
            key: "active",
            label: "State",
            render: (row) => <StatusPill value={row.is_active ? "ACTIVE" : "INACTIVE"} />,
          },
        ]}
      />
    </>
  );
}

export function AuthorizationEventsPage() {
  const [decision, setDecision] = useState("");
  const load = useCallback(
    (params: PageParams) =>
      authorizationEvents.list({ ...params, decision: decision || undefined }),
    [decision],
  );
  return (
    <RemoteTable
      key={decision}
      title="Authorization events"
      description="Recorded tool-call decisions for agents owned by your account. Every outcome is read from the backend event log."
      load={load}
      rowKey={(row) => row.id}
      filters
      filter={decision}
      onFilter={(value) => setDecision(value)}
      filterOptions={[
        { label: "Allowed", value: "ALLOW" },
        { label: "Denied", value: "DENY" },
        { label: "Pending approval", value: "PENDING_APPROVAL" },
        { label: "Expired", value: "EXPIRED" },
      ]}
      emptyTitle="No authorization events"
      emptyDescription="No tool-call decision events were recorded for this account."
      columns={[
        {
          key: "time",
          label: "Timestamp",
          render: (row) => <span className="whitespace-nowrap">{displayDate(row.created_at)}</span>,
        },
        {
          key: "agent",
          label: "Agent",
          render: (row) => <span className="font-mono text-[10px]">{shortId(row.agent_id)}</span>,
        },
        {
          key: "tool",
          label: "Requested tool",
          render: (row) => (
            <span className="font-semibold text-slate-700">{row.tool_name_snapshot}</span>
          ),
        },
        {
          key: "decision",
          label: "Decision",
          render: (row) => <StatusPill value={row.decision} />,
        },
        {
          key: "risk",
          label: "Risk",
          render: (row) => (
            <span
              className={`font-mono text-xs ${row.risk_score >= 0.7 ? "font-bold text-rose-600" : "text-slate-500"}`}
            >
              {row.risk_score.toFixed(2)}
            </span>
          ),
        },
        {
          key: "reason",
          label: "Reason",
          render: (row) => (
            <span
              className="block max-w-56 truncate text-[10px] text-slate-500"
              title={row.decision_reason || ""}
            >
              {row.decision_reason || "—"}
            </span>
          ),
        },
      ]}
    />
  );
}

export function ApprovalsPage() {
  const canApprove = usePermission("approvals", "approve");
  const canReject = usePermission("approvals", "reject");
  const [selected, setSelected] = useState<{
    row: ApprovalRequest;
    outcome: "APPROVED" | "REJECTED";
  } | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const load = useCallback((params: PageParams) => approvals.list(params), []);
  const remote = useRemotePage(load);
  async function review() {
    if (!selected) return;
    setBusy(true);
    try {
      if (selected.outcome === "APPROVED")
        await approvals.approve(selected.row.id, note || undefined);
      else await approvals.reject(selected.row.id, note);
      setMessage(`Approval request ${selected.outcome.toLowerCase()}.`);
      setSelected(null);
      setNote("");
      remote.refresh();
    } catch (error) {
      setMessage(
        error instanceof ApiClientError
          ? error.error.message
          : "The review was not saved. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageTitle
        eyebrow="Human review"
        title="Approval queue"
        description="Review pending high-risk actions. Decisions are committed by the backend and appear here only after confirmation."
      />
      {message && (
        <div
          role="status"
          className="mb-4 rounded-lg border border-cyan-100 bg-cyan-50 px-4 py-3 text-xs text-cyan-800"
        >
          {message}
          <button className="ml-3 font-semibold underline" onClick={() => setMessage("")}>
            Dismiss
          </button>
        </div>
      )}
      <Panel
        title="Pending and reviewed requests"
        description={
          remote.result
            ? `${remote.result.meta.total} requests returned by the API`
            : "Live approval requests"
        }
        action={
          <div className="flex gap-2">
            <SearchField
              value={remote.search}
              onChange={remote.setSearch}
              placeholder="Search agent or tool"
            />
            <button
              aria-label="Refresh approvals"
              onClick={remote.refresh}
              className={neutralButton}
            >
              <RefreshCw size={13} />
            </button>
          </div>
        }
      >
        {remote.loading ? (
          <LoadingState label="Loading approvals" />
        ) : remote.error ? (
          <ErrorState message={remote.error} onRetry={remote.refresh} />
        ) : (
          <>
            <DataTable
              rows={remote.result?.data || []}
              rowKey={(row) => row.id}
              emptyTitle="Approval queue is clear"
              emptyDescription="The backend has no approval requests for agents owned by this account."
              columns={[
                {
                  key: "request",
                  label: "Request",
                  render: (row) => (
                    <div>
                      <span className="font-semibold text-slate-800">{row.tool_name}</span>
                      <span className="mt-1 block text-[10px] text-slate-400">
                        {row.agent_name} · {shortId(row.agent_id)}
                      </span>
                    </div>
                  ),
                },
                {
                  key: "risk",
                  label: "Risk score",
                  render: (row) => (
                    <span className="font-mono font-semibold text-amber-700">
                      {row.risk_score.toFixed(2)}
                    </span>
                  ),
                },
                {
                  key: "requested",
                  label: "Requested",
                  render: (row) => displayDate(row.requested_at),
                },
                {
                  key: "expires",
                  label: "Expires",
                  render: (row) => (
                    <span className="whitespace-nowrap text-[10px]">
                      {displayDate(row.expires_at)}
                    </span>
                  ),
                },
                {
                  key: "status",
                  label: "Status",
                  render: (row) => <StatusPill value={row.status} />,
                },
                {
                  key: "action",
                  label: "Review",
                  render: (row) =>
                    row.status === "PENDING" && (canApprove || canReject) ? (
                      <div className="flex gap-1.5">
                        {canApprove && (
                          <button
                            onClick={() => setSelected({ row, outcome: "APPROVED" })}
                            className="rounded-md border border-emerald-200 bg-emerald-50 px-2 py-1.5 text-[10px] font-semibold text-emerald-700"
                          >
                            Allow
                          </button>
                        )}
                        {canReject && (
                          <button
                            onClick={() => setSelected({ row, outcome: "REJECTED" })}
                            className="rounded-md border border-rose-200 bg-rose-50 px-2 py-1.5 text-[10px] font-semibold text-rose-700"
                          >
                            Deny
                          </button>
                        )}
                      </div>
                    ) : (
                      <span className="text-[10px] text-slate-400">Read only</span>
                    ),
                },
              ]}
            />
            <Pagination
              page={remote.result?.meta.page || remote.page}
              pageSize={remote.result?.meta.page_size || PAGE_SIZE}
              total={remote.result?.meta.total || 0}
              onPage={remote.setPage}
            />
          </>
        )}
      </Panel>
      {selected && (
        <ConfirmDialog
          title={`${selected.outcome === "APPROVED" ? "Approve" : "Reject"} ${selected.row.tool_name}?`}
          description={`This ${selected.outcome === "APPROVED" ? "allows" : "denies"} the pending request from ${selected.row.agent_name}. The backend will record the reviewer and timestamp.`}
          confirmLabel={selected.outcome === "APPROVED" ? "Approve request" : "Reject request"}
          danger={selected.outcome === "REJECTED"}
          busy={busy}
          confirmDisabled={selected.outcome === "REJECTED" && !note.trim()}
          onCancel={() => {
            setSelected(null);
            setNote("");
          }}
          onConfirm={review}
        >
          <label className="mt-4 block text-[11px] font-semibold text-slate-600">
            Review note{selected.outcome === "REJECTED" ? " (required)" : " (optional)"}
            <textarea
              value={note}
              onChange={(event) => setNote(event.target.value)}
              maxLength={1000}
              rows={3}
              className="mt-1.5 w-full rounded-lg border border-slate-200 px-3 py-2 text-xs outline-none focus:border-cyan-500"
            />
          </label>
        </ConfirmDialog>
      )}
    </>
  );
}

export function ThreatSignalsPage() {
  const load = useCallback((params: PageParams) => threatSignals.list(params), []);
  return (
    <>
      <PageTitle
        eyebrow="Detection"
        title="Threat signals"
        description="High and critical security events associated with your account or its agents. Signals are sourced from persisted backend audit events."
      />
      <div className="mb-4 flex items-center gap-3 rounded-xl border border-amber-100 bg-amber-50/60 p-4">
        <AlertTriangle size={16} className="shrink-0 text-amber-700" />
        <p className="text-[11px] leading-5 text-amber-900">
          This view reports recorded security signals. It does not infer incidents or generate risk
          events in the browser.
        </p>
      </div>
      <RemoteTable<SecurityEvent>
        title="High-priority signals"
        description="Severity HIGH or CRITICAL · owned-agent and current-user scope"
        load={load}
        rowKey={(row) => row.id}
        emptyTitle="No high-priority signals"
        emptyDescription="The backend has not returned high or critical security events in this account scope."
        columns={[
          { key: "time", label: "Detected", render: (row) => displayDate(row.occurred_at) },
          {
            key: "signal",
            label: "Signal",
            render: (row) => (
              <span className="font-semibold text-slate-800">
                {row.event_type.replaceAll("_", " ")}
              </span>
            ),
          },
          {
            key: "severity",
            label: "Severity",
            render: (row) => <StatusPill value={row.severity} />,
          },
          {
            key: "agent",
            label: "Agent",
            render: (row) => (
              <span className="font-mono text-[10px]">
                {row.agent_id ? shortId(row.agent_id) : "—"}
              </span>
            ),
          },
          {
            key: "details",
            label: "Signal details",
            render: (row) => (
              <span
                className="block max-w-56 truncate text-[10px] text-slate-500"
                title={JSON.stringify(row.metadata_json)}
              >
                {Object.keys(row.metadata_json || {}).join(", ") || "No metadata"}
              </span>
            ),
          },
        ]}
      />
    </>
  );
}

export function AuditLogPage() {
  const [decision, setDecision] = useState("");
  const load = useCallback(
    (params: PageParams) => auditLog.list({ ...params, decision: decision || undefined }),
    [decision],
  );
  return (
    <RemoteTable
      key={decision}
      title="Audit logs"
      description="Append-only security and authorization records. Raw tool arguments and secrets are not shown."
      load={load}
      rowKey={(row) => `${row.kind}-${row.id}`}
      filters
      filter={decision}
      onFilter={setDecision}
      filterOptions={[
        { label: "Allowed", value: "ALLOW" },
        { label: "Denied", value: "DENY" },
        { label: "Pending approval", value: "PENDING_APPROVAL" },
        { label: "Expired", value: "EXPIRED" },
      ]}
      emptyTitle="No audit records"
      emptyDescription="No audit entries were returned for this account and filter."
      columns={[
        {
          key: "time",
          label: "Timestamp",
          render: (row) => (
            <span className="whitespace-nowrap">{displayDate(row.occurred_at)}</span>
          ),
        },
        {
          key: "kind",
          label: "Record type",
          render: (row) => (
            <span className="rounded-md bg-slate-100 px-2 py-1 text-[9px] font-bold tracking-wide text-slate-600">
              {row.kind}
            </span>
          ),
        },
        {
          key: "event",
          label: "Event",
          render: (row) => (
            <span className="font-semibold text-slate-700">
              {row.event_type.replaceAll("_", " ")}
              {row.tool_name ? ` · ${row.tool_name}` : ""}
            </span>
          ),
        },
        {
          key: "decision",
          label: "Decision",
          render: (row) =>
            row.decision ? (
              <StatusPill value={row.decision} />
            ) : (
              <span className="text-slate-400">—</span>
            ),
        },
        {
          key: "severity",
          label: "Severity",
          render: (row) => <StatusPill value={row.severity} />,
        },
        {
          key: "reason",
          label: "Reason",
          render: (row) => (
            <span className="block max-w-48 truncate text-[10px] text-slate-500">
              {row.reason || "—"}
            </span>
          ),
        },
      ]}
    />
  );
}

export function OverviewPage() {
  const [user, setUser] = useState<User | null>(null);
  const [summary, setSummary] = useState<{
    agents?: number;
    tools?: number;
    policies?: number;
    approvals?: number;
    denials?: number;
    threats?: number;
  }>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [me, permissions] = await Promise.all([auth.me(), auth.permissions()]);
      setUser(me);
      const granted = new Set(
        permissions.map(([resource, permission]) => `${resource}:${permission}`),
      );
      if (me.roles.includes("super_admin"))
        ["agents:read", "tools:read", "policies:read", "approvals:read", "audit_log:read"].forEach(
          (key) => granted.add(key),
        );
      const calls: [keyof typeof summary, Promise<{ meta: { total: number } }>][] = [];
      if (granted.has("agents:read"))
        calls.push([
          "agents",
          agents
            .list({ page: 1, page_size: 1 })
            .then((r) => ({ meta: { total: r.total }, data: [] })),
        ]);
      if (granted.has("tools:read")) calls.push(["tools", tools.list({ page: 1, page_size: 1 })]);
      if (granted.has("policies:read"))
        calls.push(["policies", policies.list({ page: 1, page_size: 1 })]);
      if (granted.has("approvals:read"))
        calls.push(["approvals", approvals.list({ page: 1, page_size: 1 })]);
      if (granted.has("audit_log:read")) {
        calls.push([
          "denials",
          authorizationEvents.list({ page: 1, page_size: 100, decision: "DENY" }),
        ]);
        calls.push(["threats", threatSignals.list({ page: 1, page_size: 1 })]);
      }
      const values = await Promise.allSettled(calls.map(([, promise]) => promise));
      const next: typeof summary = {};
      values.forEach((result, index) => {
        if (result.status === "fulfilled") {
          const key = calls[index][0];
          next[key] = key === "denials" ? result.value.meta.total : result.value.meta.total;
        }
      });
      setSummary(next);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : "Dashboard data could not be loaded from the API.",
      );
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  if (loading)
    return (
      <>
        <PageTitle
          title="Overview"
          description="Live security posture and activity for your AgentShield workspace."
        />
        <Panel>
          <LoadingState label="Loading workspace data" />
        </Panel>
      </>
    );
  if (error)
    return (
      <>
        <PageTitle
          title="Overview"
          description="Live security posture and activity for your AgentShield workspace."
        />
        <Panel>
          <ErrorState message={error} onRetry={() => void refresh()} />
        </Panel>
      </>
    );
  const metric = (value: number | undefined) =>
    value === undefined ? "—" : value.toLocaleString();
  return (
    <>
      <PageTitle
        eyebrow="Control plane"
        title="Security overview"
        description={`Welcome${user?.full_name ? ` back, ${user.full_name}` : ""}. Metrics below come from current backend records in your access scope.`}
        action={
          <button onClick={() => void refresh()} className={neutralButton}>
            <RefreshCw size={13} />
            Refresh data
          </button>
        }
      />
      <div className="mb-7 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        <MetricCard
          label="Registered agents"
          value={metric(summary.agents)}
          detail="Owned by your account"
          icon={Bot}
          tone="cyan"
        />
        <MetricCard
          label="Registered tools"
          value={metric(summary.tools)}
          detail="Backend tool catalog"
          icon={Wrench}
          tone="blue"
        />
        <MetricCard
          label="Active policies"
          value={metric(summary.policies)}
          detail="Backend policy records"
          icon={ShieldCheck}
          tone="blue"
        />
        <MetricCard
          label="Approval requests"
          value={metric(summary.approvals)}
          detail="Pending and reviewed"
          icon={CheckCheck}
          tone="amber"
        />
        <MetricCard
          label="Denied actions"
          value={metric(summary.denials)}
          detail="Recorded authorization decisions"
          icon={ShieldX}
          tone="red"
        />
        <MetricCard
          label="Threat signals"
          value={metric(summary.threats)}
          detail="High and critical events"
          icon={AlertTriangle}
          tone="amber"
        />
      </div>
      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Panel
          title="Enforcement activity"
          description="Recent authorization decisions reported by the API"
          action={
            <a
              href="/authorization-events"
              className="text-[10px] font-semibold text-cyan-700 hover:text-cyan-900"
            >
              View events →
            </a>
          }
        >
          <div className="grid min-h-40 place-items-center px-6 text-center">
            <div>
              <span className="mx-auto mb-3 grid size-10 place-items-center rounded-xl bg-cyan-50 text-cyan-700">
                <Activity size={18} />
              </span>
              <p className="text-xs font-semibold text-slate-700">Live event stream</p>
              <p className="mt-1 text-[11px] text-slate-400">
                Detailed allow, deny and pending outcomes are available in Authorization events.
              </p>
            </div>
          </div>
        </Panel>
        <Panel title="Security posture" description="Signals and approvals from persisted records">
          <div className="space-y-4 px-5 pb-5 pt-1">
            <div className="flex items-center gap-3 rounded-lg bg-rose-50/70 p-3">
              <span className="grid size-8 place-items-center rounded-lg bg-white text-rose-600">
                <ShieldX size={15} />
              </span>
              <span className="flex-1 text-[11px] font-semibold text-slate-700">
                Denied actions
              </span>
              <span className="font-mono text-sm font-bold text-rose-700">
                {metric(summary.denials)}
              </span>
            </div>
            <div className="flex items-center gap-3 rounded-lg bg-amber-50/70 p-3">
              <span className="grid size-8 place-items-center rounded-lg bg-white text-amber-700">
                <Clock3 size={15} />
              </span>
              <span className="flex-1 text-[11px] font-semibold text-slate-700">Review queue</span>
              <span className="font-mono text-sm font-bold text-amber-700">
                {metric(summary.approvals)}
              </span>
            </div>
            <div className="flex items-center gap-3 rounded-lg bg-slate-50 p-3">
              <span className="grid size-8 place-items-center rounded-lg bg-white text-slate-600">
                <CircleDot size={15} />
              </span>
              <span className="flex-1 text-[11px] font-semibold text-slate-700">
                Signals detected
              </span>
              <span className="font-mono text-sm font-bold text-slate-700">
                {metric(summary.threats)}
              </span>
            </div>
          </div>
        </Panel>
      </div>
      <div className="mt-4 rounded-xl border border-blue-100 bg-blue-50/60 px-4 py-3 text-[10px] leading-5 text-blue-800">
        No trend chart is shown until the backend provides time-bucketed event data. Counts above
        represent records fetched directly from AgentShield APIs.
      </div>
    </>
  );
}

export function SettingsPage() {
  const [user, setUser] = useState<User | null>(null);
  const [grants, setGrants] = useState<PermissionGrant[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const reload = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [me, access] = await Promise.all([auth.me(), auth.permissions()]);
      setUser(me);
      setGrants(access);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError ? reason.error.message : "Settings could not be loaded.",
      );
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    void reload();
  }, [reload]);
  async function changePassword(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setStatus("");
    try {
      await auth.changePassword(current, next);
      setCurrent("");
      setNext("");
      setStatus("Password changed. Other active sessions were revoked by the backend.");
    } catch (reason) {
      setStatus(
        reason instanceof ApiClientError ? reason.error.message : "Password change failed.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <PageTitle
        eyebrow="Workspace"
        title="Settings"
        description="Review your signed-in identity, effective permissions and account security options."
      />
      {loading ? (
        <Panel>
          <LoadingState label="Loading account settings" />
        </Panel>
      ) : error ? (
        <Panel>
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      ) : (
        <div className="grid gap-4 xl:grid-cols-2">
          <Panel
            title="Signed-in account"
            description="Identity and assigned roles returned by the session API"
          >
            <div className="space-y-4 px-5 pb-5">
              <InfoRow label="Name" value={user?.full_name || "Not provided"} />
              <InfoRow label="Email" value={user?.email || "—"} />
              <InfoRow label="Account status" value={user?.is_active ? "Active" : "Inactive"} />
              <InfoRow label="Assigned roles" value={user?.roles.join(", ") || "No roles"} />
            </div>
          </Panel>
          <Panel
            title="Effective permissions"
            description="Current permissions calculated by the backend"
          >
            <div className="flex flex-wrap gap-2 px-5 pb-5">
              {grants.length ? (
                grants.map(([resource, action]) => (
                  <span
                    key={`${resource}:${action}`}
                    className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[10px] text-slate-600"
                  >
                    {resource}:{action}
                  </span>
                ))
              ) : (
                <p className="py-2 text-xs text-slate-400">
                  No explicit permissions were returned.
                </p>
              )}
            </div>
          </Panel>
          <Panel
            title="Change password"
            description="The backend enforces password policy and revokes active sessions"
          >
            <form onSubmit={changePassword} className="space-y-3 px-5 pb-5">
              {status && (
                <p role="status" className="rounded-lg bg-cyan-50 p-3 text-xs text-cyan-800">
                  {status}
                </p>
              )}
              <label className="block text-[11px] font-semibold text-slate-600">
                Current password
                <input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={current}
                  onChange={(event) => setCurrent(event.target.value)}
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 px-3 text-sm outline-none focus:border-cyan-500"
                />
              </label>
              <label className="block text-[11px] font-semibold text-slate-600">
                New password
                <input
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  required
                  value={next}
                  onChange={(event) => setNext(event.target.value)}
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 px-3 text-sm outline-none focus:border-cyan-500"
                />
                <span className="mt-1 block font-normal text-slate-400">
                  At least 12 characters
                </span>
              </label>
              <button disabled={busy} className={primaryButton}>
                {busy ? "Updating…" : "Update password"}
              </button>
            </form>
          </Panel>
          <Panel title="Session security" description="Cookie-based session managed by the backend">
            <div className="space-y-3 px-5 pb-5">
              <InfoRow label="Session storage" value="HttpOnly secure cookie" />
              <InfoRow label="CSRF defense" value="Server-issued token on mutations" />
              <InfoRow label="Authorization" value="Re-evaluated by API on every request" />
            </div>
          </Panel>
        </div>
      )}
    </>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-wrap justify-between gap-2 border-b border-slate-100 pb-3 last:border-0 last:pb-0">
      <span className="text-[11px] text-slate-400">{label}</span>
      <span className="max-w-[65%] break-words text-right text-[11px] font-semibold text-slate-700">
        {value}
      </span>
    </div>
  );
}

export function IntegrationsPage() {
  const canRead = usePermission("integrations", "read");
  const canManage = usePermission("integrations", "manage");
  const [status, setStatus] = useState<GithubStatus | null>(null);
  const [installations, setInstallations] = useState<GithubInstallation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDisconnect, setConfirmDisconnect] = useState<GithubInstallation | null>(null);
  const [repoView, setRepoView] = useState<{
    installation: GithubInstallation;
    repositories: GithubRepository[];
  } | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [statusResult, installationResult] = await Promise.all([
        github.status(),
        github.listInstallations(),
      ]);
      setStatus(statusResult);
      setInstallations(installationResult);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError
          ? reason.error.message
          : "The GitHub integration could not be loaded.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  async function runAction(id: string, action: () => Promise<unknown>, success: string) {
    setBusyId(id);
    setNotice("");
    setError("");
    try {
      await action();
      setNotice(success);
      await reload();
    } catch (reason) {
      setError(reason instanceof ApiClientError ? reason.error.message : "The action failed.");
    } finally {
      setBusyId(null);
    }
  }

  async function connect() {
    setNotice("");
    setError("");
    try {
      const result = await github.connect();
      window.location.assign(result.install_url);
    } catch (reason) {
      setError(
        reason instanceof ApiClientError ? reason.error.message : "Could not start the GitHub flow.",
      );
    }
  }

  async function viewRepositories(installation: GithubInstallation) {
    setBusyId(installation.id);
    setError("");
    try {
      const repositories = await github.repositories(installation.id);
      setRepoView({ installation, repositories });
    } catch (reason) {
      setError(
        reason instanceof ApiClientError ? reason.error.message : "Repositories could not be loaded.",
      );
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageTitle
        eyebrow="System"
        title="GitHub integration"
        description="Connect a GitHub App installation, review discovered repositories, and manage status. Every GitHub operation still passes through the AgentShield gateway."
        action={
          canManage ? (
            <div className="flex gap-2">
              <button
                className={neutralButton}
                onClick={() =>
                  void runAction("catalog", () => github.seedCatalog(), "GitHub tool catalog registered.")
                }
                disabled={busyId === "catalog"}
              >
                <Wrench size={14} /> Register catalog
              </button>
              <button className={primaryButton} onClick={() => void connect()} disabled={!status?.configured}>
                <Plug size={14} /> Connect GitHub
              </button>
            </div>
          ) : undefined
        }
      />
      {notice && (
        <p role="status" className="mb-4 rounded-lg bg-cyan-50 p-3 text-xs text-cyan-800">
          {notice}
        </p>
      )}
      {loading ? (
        <Panel>
          <LoadingState label="Loading GitHub integration" />
        </Panel>
      ) : error ? (
        <Panel>
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      ) : (
        <div className="grid gap-4">
          <Panel title="Integration status" description="Configuration reported by the backend (no secrets are exposed)">
            <div className="grid gap-4 px-5 pb-5 sm:grid-cols-2 xl:grid-cols-4">
              <InfoRow label="App configured" value={status?.configured ? "Yes" : "No"} />
              <InfoRow label="App slug" value={status?.app_slug || "—"} />
              <InfoRow label="Callback configured" value={status?.callback_configured ? "Yes" : "No"} />
              <InfoRow label="Webhook secret" value={status?.webhook_secret_configured ? "Configured" : "Missing"} />
              <InfoRow label="User OAuth (identity check)" value={status?.user_oauth_configured ? "Configured" : "Missing"} />
            </div>
            {!status?.configured && (
              <p className="border-t border-slate-100 px-5 py-3 text-[11px] text-amber-700">
                The GitHub App is not configured. Set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and
                GITHUB_APP_SLUG on the backend, then restart it. See docs/github-integration.md.
              </p>
            )}
            {status?.configured && !status?.user_oauth_configured && (
              <p className="border-t border-slate-100 px-5 py-3 text-[11px] text-amber-700">
                User-to-server OAuth is not configured, so installations cannot be ownership-verified
                and cannot be bound. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, enable &quot;Request
                user authorization (OAuth) during installation&quot;, and grant the App the Organization
                permission &quot;Members: read&quot;. See docs/github-integration.md.
              </p>
            )}
          </Panel>

          <Panel
            title="Connected installations"
            description="Each installation is bound to your tenant; repositories form the gateway allowlist"
            action={
              <button aria-label="Refresh installations" onClick={() => void reload()} className={neutralButton}>
                <RefreshCw size={14} /> Refresh
              </button>
            }
          >
            <DataTable
              rows={installations}
              rowKey={(row) => row.id}
              emptyTitle="No GitHub installations"
              emptyDescription="Connect a GitHub App installation to discover repositories and enable GitHub tools."
              columns={[
                {
                  key: "account",
                  label: "Account",
                  render: (row) => (
                    <span className="flex items-center gap-2 font-semibold text-slate-700">
                      <Github size={14} className="text-slate-400" />
                      {row.account_login}
                      <span className="text-[10px] font-normal text-slate-400">{row.account_type}</span>
                    </span>
                  ),
                },
                { key: "installation", label: "Installation ID", render: (row) => row.installation_id },
                { key: "status", label: "Status", render: (row) => <StatusPill value={row.status} /> },
                {
                  key: "verification",
                  label: "Ownership",
                  render: (row) =>
                    row.ownership_verified ? (
                      <span className="flex flex-col gap-0.5">
                        <span className="inline-flex w-fit items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                          Verified
                        </span>
                        {row.verification_method && (
                          <span className="text-[10px] text-slate-400">
                            {row.verification_method === "organization_admin"
                              ? "Org admin"
                              : row.verification_method === "personal_account_owner"
                                ? "Account owner"
                                : row.verification_method}
                          </span>
                        )}
                      </span>
                    ) : (
                      <span
                        className="inline-flex w-fit items-center gap-1 rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700"
                        title="Legacy installation bound before ownership verification. Reconnect to verify; gateway operations are blocked until then."
                      >
                        Unverified
                      </span>
                    ),
                },
                { key: "repos", label: "Repositories", render: (row) => row.repository_count },
                {
                  key: "actions",
                  label: "Actions",
                  className: "text-right",
                  render: (row) => (
                    <div className="flex flex-wrap justify-end gap-1.5">
                      <button
                        className={neutralButton}
                        disabled={busyId === row.id}
                        onClick={() => void viewRepositories(row)}
                      >
                        Repos
                      </button>
                      {canManage && !row.ownership_verified && status?.configured && (
                        <button
                          className={neutralButton}
                          disabled={busyId === row.id}
                          title="Re-run the GitHub OAuth connect flow to verify ownership of this installation"
                          onClick={() => void connect()}
                        >
                          Re-verify
                        </button>
                      )}
                      {canManage && row.status === "ACTIVE" && (
                        <>
                          <button
                            className={neutralButton}
                            disabled={busyId === row.id}
                            onClick={() =>
                              void runAction(row.id, () => github.sync(row.id), "Repositories synced.")
                            }
                          >
                            Sync
                          </button>
                          <button
                            className={neutralButton}
                            disabled={busyId === row.id}
                            onClick={() =>
                              void runAction(row.id, () => github.suspend(row.id), "Installation suspended.")
                            }
                          >
                            Suspend
                          </button>
                        </>
                      )}
                      {canManage && row.status === "SUSPENDED" && (
                        <button
                          className={neutralButton}
                          disabled={busyId === row.id}
                          onClick={() =>
                            void runAction(row.id, () => github.resume(row.id), "Installation resumed.")
                          }
                        >
                          Resume
                        </button>
                      )}
                      {canManage && row.status !== "REVOKED" && (
                        <button
                          className={neutralButton}
                          disabled={busyId === row.id}
                          onClick={() => setConfirmDisconnect(row)}
                        >
                          Disconnect
                        </button>
                      )}
                    </div>
                  ),
                },
              ]}
            />
          </Panel>

          {repoView && (
            <Panel
              title={`Repositories — ${repoView.installation.account_login}`}
              description="Discovered allowlist enforced by the gateway adapter"
              action={
                <button className={neutralButton} onClick={() => setRepoView(null)}>
                  Close
                </button>
              }
            >
              <DataTable
                rows={repoView.repositories}
                rowKey={(row) => row.id}
                emptyTitle="No repositories discovered"
                emptyDescription="Sync the installation to refresh the discovered repository allowlist."
                columns={[
                  { key: "name", label: "Repository", render: (row) => row.full_name },
                  {
                    key: "visibility",
                    label: "Visibility",
                    render: (row) => (row.private ? "Private" : "Public"),
                  },
                  { key: "branch", label: "Default branch", render: (row) => row.default_branch || "—" },
                  {
                    key: "active",
                    label: "Allowlisted",
                    render: (row) => <StatusPill value={row.is_active ? "ACTIVE" : "SUSPENDED"} />,
                  },
                ]}
              />
            </Panel>
          )}
        </div>
      )}
      {confirmDisconnect && (
        <ConfirmDialog
          title="Disconnect GitHub installation"
          description={`Revoking ${confirmDisconnect.account_login} purges its cached token and deactivates its repositories. Agents will no longer be able to operate on them.`}
          confirmLabel="Disconnect"
          danger
          busy={busyId === confirmDisconnect.id}
          onCancel={() => setConfirmDisconnect(null)}
          onConfirm={() => {
            const target = confirmDisconnect;
            setConfirmDisconnect(null);
            void runAction(target.id, () => github.disconnect(target.id), "Installation disconnected.");
          }}
        />
      )}
      {!canRead && !loading && (
        <p className="mt-4 text-[11px] text-slate-400">
          You have read-only access to integration status. Managing installations requires the
          integrations:manage permission.
        </p>
      )}
    </>
  );
}
