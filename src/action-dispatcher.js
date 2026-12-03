const deny = (reason) => ({ ok: false, reason });
const isIdentifier = (value) =>
  typeof value === "string" && value.length > 0 && value.trim() === value && !/[\u0000-\u001f\u007f]/.test(value);
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

function cloneJson(value, state, depth = 0) {
  if (depth > state.maxDepth) throw new TypeError("json_depth_exceeded");
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (value.length > state.maxStringLength) throw new TypeError("json_string_too_long");
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("json_number_invalid");
    return value;
  }
  if (typeof value !== "object") throw new TypeError("json_value_invalid");
  if (state.seen.has(value)) throw new TypeError("json_cycle_detected");
  state.seen.add(value);

  let output;
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || value.length > state.maxArrayLength) {
      throw new TypeError("json_array_invalid");
    }
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.some((key) => typeof key !== "string") ||
        ownKeys.length !== value.length + 1 ||
        ownKeys.some((key) => key !== "length" && !/^(0|[1-9]\d*)$/.test(key))) {
      throw new TypeError("json_array_shape_invalid");
    }
    output = [];
    for (let i = 0; i < value.length; i++) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
      if (!descriptor || !("value" in descriptor) || !descriptor.enumerable) {
        throw new TypeError("json_array_item_invalid");
      }
      output.push(cloneJson(descriptor.value, state, depth + 1));
    }
  } else {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("json_object_invalid");
    }
    const keys = Reflect.ownKeys(value);
    if (keys.length > state.maxObjectKeys || keys.some((key) => typeof key !== "string")) {
      throw new TypeError("json_object_shape_invalid");
    }
    output = Object.create(null);
    for (const key of keys) {
      if (!key || key.length > 64 || /[\\u0000-\\u001f\\u007f]/.test(key) || key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new TypeError("json_object_key_invalid");
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !("value" in descriptor) || !descriptor.enumerable) {
        throw new TypeError("json_object_property_invalid");
      }
      output[key] = cloneJson(descriptor.value, state, depth + 1);
    }
  }

  state.seen.delete(value);
  return output;
}

function sanitizeJson(value, maxBytes) {
  const state = {
    seen: new WeakSet(),
    maxDepth: 8,
    maxStringLength: 4096,
    maxArrayLength: 100,
    maxObjectKeys: 64
  };
  const copy = cloneJson(value, state);
  const encoded = JSON.stringify(copy);
  if (Buffer.byteLength(encoded, "utf8") > maxBytes) throw new TypeError("json_payload_too_large");
  return copy;
}

function deepFreeze(value) {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

/**
 * Dispatch only to host-owned, explicitly registered handlers.
 * Every invocation passes the permission gate; plugin package code is never loaded.
 */
export function createActionDispatcher({ permissionGate, handlers, maxInputBytes = 16 * 1024,
  maxOutputBytes = 16 * 1024 } = {}) {
  if (!isRecord(permissionGate) || typeof permissionGate.authorize !== "function") {
    throw new TypeError("permission_gate_required");
  }
  if (!Array.isArray(handlers) ||
      !Number.isSafeInteger(maxInputBytes) || maxInputBytes <= 0 ||
      !Number.isSafeInteger(maxOutputBytes) || maxOutputBytes <= 0) {
    throw new TypeError("dispatcher_configuration_invalid");
  }

  const registry = new Map();
  for (const item of handlers) {
    if (!isRecord(item) || (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null)) {
      throw new TypeError("host_handler_record_invalid");
    }
    const ownKeys = Reflect.ownKeys(item);
    if (ownKeys.length !== 3 ||
        !["pluginId", "actionId", "handler"].every((key) => ownKeys.includes(key)) ||
        ownKeys.some((key) => {
          const descriptor = Object.getOwnPropertyDescriptor(item, key);
          return !descriptor || !("value" in descriptor) || !descriptor.enumerable;
        }) ||
        !isIdentifier(item.pluginId) || !isIdentifier(item.actionId) ||
        typeof item.handler !== "function") {
      throw new TypeError("host_handler_record_invalid");
    }
    const key = item.pluginId + "\0" + item.actionId;
    if (registry.has(key)) throw new TypeError("duplicate_host_handler");
    registry.set(key, item.handler);
  }

  return Object.freeze({
    async dispatch({ pluginId, actionId, input = null } = {}) {
      if (!isIdentifier(pluginId) || !isIdentifier(actionId)) return deny("invalid_action_request");

      let safeInput;
      try {
        safeInput = deepFreeze(sanitizeJson(input, maxInputBytes));
      } catch {
        return deny("action_input_invalid");
      }

      let authorization;
      try {
        authorization = await permissionGate.authorize({ pluginId, actionId });
      } catch {
        return deny("authorization_unavailable");
      }
      if (!isRecord(authorization) || authorization.allowed !== true) {
        return deny("action_not_authorized");
      }

      const handler = registry.get(pluginId + "\0" + actionId);
      if (!handler) return deny("host_handler_unavailable");

      try {
        const result = await handler(Object.freeze({ pluginId, actionId, input: safeInput }));
        const safeResult = deepFreeze(sanitizeJson(result, maxOutputBytes));
        return { ok: true, reason: "action_dispatched", result: safeResult };
      } catch {
        return deny("host_handler_failed");
      }
    }
  });
}
