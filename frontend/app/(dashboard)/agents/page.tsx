/**
 * Agents dashboard page — placeholder for Phase 1.
 * This page will list registered agents with status, owner, and actions.
 * All data is fetched from the backend — no mock data.
 */

export default function AgentsPage() {
  return (
    <div className="p-8">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-gray-900">Agents</h1>
        <p className="mt-1 text-sm text-gray-500">
          Manage registered AI agents and their API credentials.
        </p>
      </div>

      {/* Phase 0 stub — will be replaced with real data in Phase 1 */}
      <div className="rounded-xl border border-dashed border-gray-300 bg-white p-12 text-center">
        <div className="text-4xl mb-4">🤖</div>
        <h2 className="text-lg font-medium text-gray-900 mb-2">No agents yet</h2>
        <p className="text-sm text-gray-500 mb-4">
          Agent registration will be implemented in Phase 1.
        </p>
        <div className="inline-flex items-center px-3 py-1 rounded-full bg-blue-50 text-blue-700 text-xs font-medium">
          Phase 1 — Identity & Registration
        </div>
      </div>
    </div>
  );
}
