import { h } from 'preact';
import { useEffect, useState } from 'preact/hooks';

export interface BlacklistEntry {
  id: string;
  eid_pattern: string;
  reason: string;
  enabled: boolean;
  created_at: number;
  created_by: string;
}

export interface PolicyStatusResponse {
  config: {
    local_eid: string;
    node_eids: string[];
    callsign?: string | null;
    is_digipeater: boolean;
    supported_aliases: string[];
    trapped_aliases: string[];
    hop_limit: number;
    treb_block_type: number;
    record_treb: boolean;
    active_profile: string;
    custom_ingress_rego?: string | null;
    custom_egress_rego?: string | null;
    custom_routing_rego?: string | null;
  };
  sources: {
    constants: string;
    helpers: string;
    ingress: string;
    egress: string;
    routing: string;
  };
}

export interface DecisionAuditEntry {
  id: number;
  timestamp: number;
  phase: string;
  bundle_id: string;
  source: string;
  destination: string;
  peer_eid?: string | null;
  action: string;
  reason: string;
  route_key?: string | null;
}

export interface AnsrvrSubscription {
  group_name: string;
  member_eid: string;
  member_node_eid: string;
  subscribed_at_ms: number;
  expires_at_ms: number;
}

export interface AnsrvrGroupSummary {
  group_name: string;
  members: AnsrvrSubscription[];
}

const API_BASE = '/api/rego_routing/v1';

export function RegoRoutingTab() {
  const [blacklist, setBlacklist] = useState<BlacklistEntry[]>([]);
  const [policyStatus, setPolicyStatus] = useState<PolicyStatusResponse | null>(null);
  const [decisions, setDecisions] = useState<DecisionAuditEntry[]>([]);
  const [groups, setGroups] = useState<AnsrvrGroupSummary[]>([]);

  const [newPattern, setNewPattern] = useState('');
  const [newReason, setNewReason] = useState('');

  const [hopLimit, setHopLimit] = useState(16);
  const [trebBlockType, setTrebBlockType] = useState(201);
  const [customIngress, setCustomIngress] = useState('');
  const [customEgress, setCustomEgress] = useState('');
  const [customRouting, setCustomRouting] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [blRes, polRes, decRes, grpRes] = await Promise.all([
        fetch(`${API_BASE}/blacklist`),
        fetch(`${API_BASE}/policy`),
        fetch(`${API_BASE}/decisions`),
        fetch(`${API_BASE}/groups`).catch(() => null),
      ]);
      if (!blRes.ok) throw new Error(`Blacklist HTTP ${blRes.status}`);
      if (!polRes.ok) throw new Error(`Policy HTTP ${polRes.status}`);
      if (!decRes.ok) throw new Error(`Decisions HTTP ${decRes.status}`);

      const blData: BlacklistEntry[] = await blRes.json();
      const polData: PolicyStatusResponse = await polRes.json();
      const decData: DecisionAuditEntry[] = await decRes.json();
      const grpData: AnsrvrGroupSummary[] = grpRes && grpRes.ok ? await grpRes.json() : [];

      setBlacklist(blData);
      setPolicyStatus(polData);
      setHopLimit(polData.config.hop_limit);
      setTrebBlockType(polData.config.treb_block_type);
      setCustomIngress(polData.config.custom_ingress_rego ?? polData.sources.ingress);
      setCustomEgress(polData.config.custom_egress_rego ?? polData.sources.egress);
      setCustomRouting(polData.config.custom_routing_rego ?? polData.sources.routing);
      setDecisions(decData);
      setGroups(grpData);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleAddBlacklist = async (e: Event) => {
    e.preventDefault();
    if (!newPattern.trim()) return;
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`${API_BASE}/blacklist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          eid_pattern: newPattern.trim(),
          reason: newReason.trim(),
          enabled: true,
        }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      setNewPattern('');
      setNewReason('');
      setStatusMsg('EID added to Rego blacklist.');
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleBlacklist = async (entry: BlacklistEntry) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/blacklist/${encodeURIComponent(entry.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !entry.enabled }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteBlacklist = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/blacklist/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSavePolicy = async (resetToDefault: boolean) => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const payload = resetToDefault
        ? { reset_to_default: true, hop_limit: hopLimit, treb_block_type: trebBlockType }
        : {
            active_profile: 'custom',
            hop_limit: Number(hopLimit),
            treb_block_type: Number(trebBlockType),
            custom_ingress_rego: customIngress,
            custom_egress_rego: customEgress,
            custom_routing_rego: customRouting,
          };

      const res = await fetch(`${API_BASE}/policy`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      setStatusMsg(
        resetToDefault
          ? 'Rego policy reset to embedded default profile.'
          : 'Rego policy compiled and hot-reloaded.',
      );
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearDecisions = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/decisions/clear`, { method: 'POST' });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveGroupMember = async (groupName: string, memberNodeEid: string) => {
    if (!window.confirm(`Remove ${memberNodeEid} from group ${groupName}?`)) {
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await fetch(
        `${API_BASE}/groups/${encodeURIComponent(groupName)}?member=${encodeURIComponent(memberNodeEid)}`,
        { method: 'DELETE' },
      );
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status}`);
      }
      setStatusMsg(`Removed ${memberNodeEid} from group ${groupName}.`);
      await loadAll();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="max-w-6xl mx-auto p-4 space-y-6">
      <header class="border-b pb-4 dark:border-slate-700 flex flex-wrap justify-between items-center gap-3">
        <div>
          <h1 class="text-2xl font-bold text-slate-900 dark:text-white">
            OPA / Rego Routing & Filtering
          </h1>
          <p class="text-sm text-slate-500">
            EID blacklist, RFC 9171 Hop Count, Spray-and-Wait, and APRS / TREB Trajectory
          </p>
        </div>
        {policyStatus && (
          <div class="flex items-center gap-2 text-xs">
            <span class="px-2.5 py-1 rounded-full bg-indigo-100 text-indigo-800 dark:bg-indigo-900/50 dark:text-indigo-200 font-semibold">
              Profile: {policyStatus.config.active_profile}
            </span>
            <span class="px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300">
              TREB Block: {policyStatus.config.treb_block_type}
            </span>
            <span class="px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300">
              TREB Recording: {policyStatus.config.record_treb ? 'On' : 'Off'}
            </span>
          </div>
        )}
      </header>

      {error && (
        <div class="p-3 bg-rose-50 text-rose-800 border border-rose-200 rounded-lg text-sm">
          {error}
        </div>
      )}

      {statusMsg && (
        <div class="p-3 bg-emerald-50 text-emerald-800 border border-emerald-200 rounded-lg text-sm">
          {statusMsg}
        </div>
      )}

      {/* Blacklist CRUD */}
      <section class="bg-slate-50 dark:bg-slate-800/40 p-4 rounded-xl border border-slate-200 dark:border-slate-700 space-y-4">
        <h2 class="text-lg font-semibold text-slate-800 dark:text-slate-100">
          Source EID Blacklist (Ingress Filter)
        </h2>

        <form onSubmit={handleAddBlacklist} class="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              EID Pattern (exact or wildcard *)
            </label>
            <input
              type="text"
              required
              placeholder="dtn://spam/* or ipn:99.*"
              value={newPattern}
              onInput={(e) => setNewPattern((e.target as HTMLInputElement).value)}
              class="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              Reason / comment
            </label>
            <input
              type="text"
              placeholder="Anti-spam / loop"
              value={newReason}
              onInput={(e) => setNewReason((e.target as HTMLInputElement).value)}
              class="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            class="px-4 py-2 text-sm font-semibold rounded-lg bg-rose-600 text-white hover:bg-rose-700 disabled:opacity-50"
          >
            Block EID
          </button>
        </form>

        <div class="overflow-x-auto">
          <table class="min-w-full text-sm text-left">
            <thead class="text-xs uppercase text-slate-500 border-b dark:border-slate-700">
              <tr>
                <th class="py-2 pr-4">EID Pattern</th>
                <th class="py-2 pr-4">Reason</th>
                <th class="py-2 pr-4">Status</th>
                <th class="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y dark:divide-slate-700">
              {blacklist.length === 0 ? (
                <tr>
                  <td colSpan={4} class="py-4 text-slate-500 italic">
                    No blacklisted EIDs.
                  </td>
                </tr>
              ) : (
                blacklist.map((entry) => (
                  <tr key={entry.id}>
                    <td class="py-2 pr-4 font-mono text-xs">{entry.eid_pattern}</td>
                    <td class="py-2 pr-4">{entry.reason || '—'}</td>
                    <td class="py-2 pr-4">
                      <button
                        type="button"
                        onClick={() => handleToggleBlacklist(entry)}
                        disabled={busy}
                        class={`px-2 py-0.5 rounded-full text-xs font-medium ${
                          entry.enabled
                            ? 'bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-200'
                            : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'
                        }`}
                      >
                        {entry.enabled ? 'Active' : 'Inactive'}
                      </button>
                    </td>
                    <td class="py-2 text-right">
                      <button
                        type="button"
                        onClick={() => handleDeleteBlacklist(entry.id)}
                        disabled={busy}
                        class="text-xs text-rose-600 hover:underline"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* ANSRVR Groups & Subscriptions */}
      <section class="bg-slate-50 dark:bg-slate-800/40 p-4 rounded-xl border border-slate-200 dark:border-slate-700 space-y-4">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <div>
            <h2 class="text-lg font-semibold text-slate-800 dark:text-slate-100">
              ANSRVR Groups & Subscriptions ({groups.length})
            </h2>
            <p class="text-xs text-slate-500">
              Managed via bundles to{' '}
              <span class="font-mono">
                {policyStatus?.config.local_eid ?? 'dtn://<node>/'}ansrvr
              </span>{' '}
              (<span class="font-mono">J &lt;GROUP&gt;</span>,{' '}
              <span class="font-mono">U &lt;GROUP&gt;</span>,{' '}
              <span class="font-mono">CQ &lt;GROUP&gt; &lt;MSG&gt;</span>)
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={loadAll}
            class="px-3 py-1 text-xs rounded-lg border border-slate-300 dark:border-slate-600 disabled:opacity-50"
          >
            Refresh
          </button>
        </div>

        {groups.length === 0 ? (
          <p class="text-sm text-slate-500 italic">
            No active ANSRVR group subscriptions. Send <span class="font-mono">J ARES</span> to{' '}
            <span class="font-mono">
              {policyStatus?.config.local_eid ?? 'dtn://<node>/'}ansrvr
            </span>{' '}
            to subscribe, then route with <span class="font-mono">ARES2-2</span>.
          </p>
        ) : (
          <div class="space-y-4">
            {groups.map((grp) => (
              <div
                key={grp.group_name}
                class="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/50 p-3 space-y-2"
              >
                <div class="flex items-center justify-between">
                  <span class="font-mono text-sm font-bold text-indigo-700 dark:text-indigo-300">
                    {grp.group_name}
                  </span>
                  <span class="px-2 py-0.5 rounded-full text-xs bg-indigo-100 text-indigo-800 dark:bg-indigo-900/50 dark:text-indigo-200">
                    {grp.members.length} subscriber{grp.members.length === 1 ? '' : 's'}
                  </span>
                </div>
                <div class="overflow-x-auto">
                  <table class="min-w-full text-xs text-left">
                    <thead class="uppercase text-slate-500 border-b dark:border-slate-700">
                      <tr>
                        <th class="py-1.5 pr-4">Reply EID</th>
                        <th class="py-1.5 pr-4">Node EID</th>
                        <th class="py-1.5 pr-4">Expires (UTC)</th>
                        <th class="py-1.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody class="divide-y dark:divide-slate-700">
                      {grp.members.map((m) => (
                        <tr key={`${grp.group_name}:${m.member_node_eid}`}>
                          <td class="py-1.5 pr-4 font-mono">{m.member_eid}</td>
                          <td class="py-1.5 pr-4 font-mono">{m.member_node_eid}</td>
                          <td class="py-1.5 pr-4 font-mono">
                            {new Date(m.expires_at_ms).toISOString()}
                          </td>
                          <td class="py-1.5 text-right">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() =>
                                handleRemoveGroupMember(grp.group_name, m.member_node_eid)
                              }
                              class="text-xs text-rose-600 hover:underline disabled:opacity-50"
                            >
                              Remove
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Policy Profile & Editor */}
      <section class="bg-slate-50 dark:bg-slate-800/40 p-4 rounded-xl border border-slate-200 dark:border-slate-700 space-y-4">
        <div class="flex flex-wrap justify-between items-center gap-2">
          <h2 class="text-lg font-semibold text-slate-800 dark:text-slate-100">
            Active OPA / Rego Policies
          </h2>
          <div class="flex gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => handleSavePolicy(true)}
              class="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-600 hover:bg-slate-100 dark:hover:bg-slate-700"
            >
              Reset (default)
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => handleSavePolicy(false)}
              class="px-3 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              Compile & Apply
            </button>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              Default Hop Limit (Type 10)
            </label>
            <input
              type="number"
              min={1}
              max={255}
              value={hopLimit}
              onInput={(e) => setHopLimit(Number((e.target as HTMLInputElement).value))}
              class="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              TREB Block Type (path history, 192–255)
            </label>
            <input
              type="number"
              min={192}
              max={255}
              value={trebBlockType}
              onInput={(e) => setTrebBlockType(Number((e.target as HTMLInputElement).value))}
              class="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              ingress.rego (`package dtn.ingress`)
            </label>
            <textarea
              rows={12}
              value={customIngress}
              onInput={(e) => setCustomIngress((e.target as HTMLTextAreaElement).value)}
              class="w-full p-2 font-mono text-xs rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              egress.rego (`package dtn.egress`)
            </label>
            <textarea
              rows={12}
              value={customEgress}
              onInput={(e) => setCustomEgress((e.target as HTMLTextAreaElement).value)}
              class="w-full p-2 font-mono text-xs rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
              routing.rego (`package dtn.routing`)
            </label>
            <textarea
              rows={12}
              value={customRouting}
              onInput={(e) => setCustomRouting((e.target as HTMLTextAreaElement).value)}
              class="w-full p-2 font-mono text-xs rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900"
            />
          </div>
        </div>
      </section>

      {/* Audit log */}
      <section class="bg-slate-50 dark:bg-slate-800/40 p-4 rounded-xl border border-slate-200 dark:border-slate-700 space-y-3">
        <div class="flex justify-between items-center">
          <h2 class="text-lg font-semibold text-slate-800 dark:text-slate-100">
            Rego Decision Audit Log ({decisions.length})
          </h2>
          <div class="flex gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={loadAll}
              class="px-3 py-1 text-xs rounded-lg border border-slate-300 dark:border-slate-600 disabled:opacity-50"
            >
              Refresh
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={handleClearDecisions}
              class="px-3 py-1 text-xs rounded-lg border border-slate-300 dark:border-slate-600 text-rose-600 disabled:opacity-50"
            >
              Clear
            </button>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="min-w-full text-xs text-left">
            <thead class="uppercase text-slate-500 border-b dark:border-slate-700">
              <tr>
                <th class="py-2 pr-3">Phase</th>
                <th class="py-2 pr-3">Action</th>
                <th class="py-2 pr-3">Source → Dest</th>
                <th class="py-2 pr-3">Route Key / Peer</th>
                <th class="py-2">Reason</th>
              </tr>
            </thead>
            <tbody class="divide-y dark:divide-slate-700">
              {decisions.length === 0 ? (
                <tr>
                  <td colSpan={5} class="py-4 text-slate-500 italic">
                    No Rego evaluations recorded yet.
                  </td>
                </tr>
              ) : (
                decisions.map((d) => (
                  <tr key={d.id}>
                    <td class="py-2 pr-3 font-mono">{d.phase}</td>
                    <td class="py-2 pr-3 font-semibold">{d.action}</td>
                    <td class="py-2 pr-3 font-mono">
                      {d.source} → {d.destination}
                    </td>
                    <td class="py-2 pr-3 font-mono">{d.route_key || d.peer_eid || '—'}</td>
                    <td class="py-2">{d.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
