import { evaluatePluginPermission } from "./permission-policy.js";

const deny = (reason) => ({ allowed: false, reason });
const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isIdentifier = (value) =>
  typeof value === "string" && value.length > 0 && value.trim() === value;
const isPrincipal = (value) =>
  isRecord(value) &&
  isIdentifier(value.issuer) &&
  isIdentifier(value.subject);

/**
 * Create a permission gate around an explicitly injected trusted-record
 * repository. The caller must supply a principal created by trusted server-side
 * authentication middleware, never by copying client request fields.
 *
 * Repository contract:
 * - getInstallation({ issuer, subject, pluginId })
 * - getPlugin({ pluginId, version })
 * - getApproval({ pluginId, version, packageSha256 })
 * - getAction({ pluginId, version, actionId })
 *
 * The installation record must include ownerIssuer, ownerSubject, version,
 * and hash. All repository records must be authenticated by the adapter.
 */
export function createPermissionGate(repository) {
  const methods = [
    "getInstallation",
    "getPlugin",
    "getApproval",
    "getAction"
  ];

  if (!isRecord(repository) || !methods.every(
    (method) => typeof repository[method] === "function"
  )) {
    throw new TypeError("repository_contract_invalid");
  }

  return Object.freeze({
    async authorize(request = {}) {
      if (!isRecord(request)) {
        return deny("invalid_request");
      }

      const { principal, pluginId, actionId } = request;
      if (!isPrincipal(principal) ||
          !isIdentifier(pluginId) ||
          !isIdentifier(actionId)) {
        return deny("invalid_request");
      }

      try {
        // Load the installation first: its exact version and digest determine
        // which immutable plugin, approval, and action records may be checked.
        const installation = await repository.getInstallation({
          issuer: principal.issuer,
          subject: principal.subject,
          pluginId
        });

        if (!isRecord(installation)) {
          return deny("trusted_record_missing");
        }

        if (installation.ownerIssuer !== principal.issuer ||
            installation.ownerSubject !== principal.subject) {
          return deny("installation_owner_mismatch");
        }
        if (installation.pluginId !== pluginId) {
          return deny("installation_plugin_mismatch");
        }
        if (!isIdentifier(installation.version) ||
            !isIdentifier(installation.hash)) {
          return deny("invalid_installation_identity");
        }

        const versionRef = {
          pluginId,
          version: installation.version
        };

        const [plugin, approval, action] = await Promise.all([
          repository.getPlugin(versionRef),
          repository.getApproval({
            ...versionRef,
            packageSha256: installation.hash
          }),
          repository.getAction({
            ...versionRef,
            actionId
          })
        ]);

        if (![plugin, approval, action].every(isRecord)) {
          return deny("trusted_record_missing");
        }

        if (plugin.id !== pluginId) {
          return deny("plugin_request_mismatch");
        }
        if (action.id !== actionId) {
          return deny("action_request_mismatch");
        }

        const permission = evaluatePluginPermission({
          installation,
          plugin,
          approval,
          action
        });

        if (!permission.allowed) {
          return permission;
        }

        return Object.freeze({
          ...permission,
          pluginVersion: plugin.version,
          packageSha256: plugin.hash
        });
      } catch {
        // Do not expose storage errors or accidentally fail open.
        return deny("trusted_record_unavailable");
      }
    }
  });
}
