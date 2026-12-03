const clone = (value) => value === undefined ? undefined : structuredClone(value);

/**
 * Test-only repository adapter. It keeps trusted fixtures in memory and
 * refuses duplicate installs or attempts to enable unknown installations.
 */
export function createMemoryRepository({ plugins = [], approvals = [], actions = [] } = {}) {
  const pluginRecords = new Map(plugins.map((item) => [item.id, clone(item)]));
  const approvalRecords = new Map(approvals.map((item) => [item.pluginId, clone(item)]));
  const actionRecords = new Map(actions.map((item) => [item.id, clone(item)]));
  const installations = new Map();

  return Object.freeze({
    async getPlugin(pluginId) { return clone(pluginRecords.get(pluginId)); },
    async getApproval(pluginId) { return clone(approvalRecords.get(pluginId)); },
    async getAction(pluginId, actionId) {
      const action = actionRecords.get(actionId);
      return action?.pluginId === pluginId ? clone(action) : undefined;
    },
    async getInstallation(pluginId) { return clone(installations.get(pluginId)); },
    async createInstallation(record) {
      if (!record || typeof record !== "object" || record.enabled !== false ||
          typeof record.pluginId !== "string" || installations.has(record.pluginId)) {
        throw new Error("installation_record_rejected");
      }
      const saved = clone(record);
      installations.set(record.pluginId, saved);
      return clone(saved);
    },
    async setInstallationEnabled(pluginId, enabled) {
      const current = installations.get(pluginId);
      if (!current || typeof enabled !== "boolean") return { enabled: false };
      const updated = { ...current, enabled };
      installations.set(pluginId, updated);
      return clone(updated);
    },
    snapshot() {
      return {
        installations: clone([...installations.values()]),
        plugins: clone([...pluginRecords.values()]),
        approvals: clone([...approvalRecords.values()])
      };
    }
  });
}
