import test from "node:test";
import assert from "node:assert/strict";
import { createIsolatedExecutionDispatcher } from "../src/execution-dispatcher.js";

const principal = {
  issuer: "https://identity.example",
  subject: "user-123"
};
const authorization = {
  allowed: true,
  reason: "authorized",
  pluginVersion: "1.2.0",
  packageSha256: "a".repeat(64)
};
const request = (overrides = {}) => ({
  principal,
  pluginId: "example.plugin",
  actionId: "profile.lookup",
  input: { query: "hello" },
  requestId: "request-123",
  ...overrides
});
const makeDispatcher = ({
  authorizationResult = authorization,
  execute = async () => ({ ok: true, output: { answer: "hello" } })
} = {}) => {
  const calls = [];
  const permissionGate = {
    async authorize(value) {
      calls.push({ type: "authorize", value });
      return authorizationResult;
    }
  };
  const sandboxExecutor = {
    async execute(value) {
      calls.push({ type: "execute", value });
      return execute(value);
    }
  };
  return {
    calls,
    dispatcher: createIsolatedExecutionDispatcher({
      permissionGate,
      sandboxExecutor
    })
  };
};

test("sends only an authorized, version-pinned action to the isolated executor", async () => {
  const { dispatcher, calls } = makeDispatcher();
  const result = await dispatcher.dispatch(request());

  assert.deepEqual(result, {
    executed: true,
    output: Object.assign(Object.create(null), { answer: "hello" })
  });
  assert.deepEqual(calls.map((call) => call.type), ["authorize", "execute"]);
  assert.deepEqual(calls[0].value, {
    principal,
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  });
  assert.deepEqual(calls[1].value, {
    principal,
    pluginId: "example.plugin",
    pluginVersion: "1.2.0",
    packageSha256: "a".repeat(64),
    actionId: "profile.lookup",
    input: Object.assign(Object.create(null), { query: "hello" }),
    requestId: "request-123"
  });
});

test("never calls the executor when permission is denied", async () => {
  const { dispatcher, calls } = makeDispatcher({
    authorizationResult: { allowed: false, reason: "permission_not_granted" }
  });
  assert.deepEqual(await dispatcher.dispatch(request()), {
    executed: false,
    reason: "permission_not_granted"
  });
  assert.deepEqual(calls.map((call) => call.type), ["authorize"]);
});

test("never calls the executor when authorization omits package identity", async () => {
  const { dispatcher, calls } = makeDispatcher({
    authorizationResult: { allowed: true, reason: "authorized" }
  });
  assert.deepEqual(await dispatcher.dispatch(request()), {
    executed: false,
    reason: "authorized_package_identity_missing"
  });
  assert.deepEqual(calls.map((call) => call.type), ["authorize"]);
});

test("rejects malformed requests before authorization", async () => {
  const { dispatcher, calls } = makeDispatcher();
  assert.deepEqual(await dispatcher.dispatch(request({ principal: null })), {
    executed: false,
    reason: "invalid_request"
  });
  assert.deepEqual(calls, []);
});

test("rejects oversized input before authorization or execution", async () => {
  const { dispatcher, calls } = makeDispatcher();
  const result = await dispatcher.dispatch(request({
    input: { text: "x".repeat(17 * 1024) }
  }));
  assert.deepEqual(result, {
    executed: false,
    reason: "invalid_action_input"
  });
  assert.deepEqual(calls, []);
});

test("rejects accessors, class instances, prototype keys, and cycles", async () => {
  const { dispatcher, calls } = makeDispatcher();
  const accessor = {};
  Object.defineProperty(accessor, "secret", {
    enumerable: true,
    get() { throw new Error("must not execute"); }
  });
  class CustomInput {
    constructor() { this.value = "no"; }
  }
  const cyclic = {};
  cyclic.self = cyclic;
  const accessorArray = [];
  Object.defineProperty(accessorArray, 0, {
    enumerable: true,
    get() { throw new Error("array getter must not run"); }
  });
  accessorArray.length = 1;

  for (const input of [
    accessor,
    new CustomInput(),
    JSON.parse('{"__proto__":{"polluted":true}}'),
    cyclic,
    { values: accessorArray }
  ]) {
    assert.equal(
      (await dispatcher.dispatch(request({ input }))).reason,
      "invalid_action_input"
    );
  }
  assert.deepEqual(calls, []);
});

test("does not expose sandbox exceptions or executor-provided error details", async () => {
  const throwing = makeDispatcher({
    execute: async () => { throw new Error("private runtime details"); }
  });
  assert.deepEqual(await throwing.dispatcher.dispatch(request()), {
    executed: false,
    reason: "sandbox_execution_unavailable"
  });

  const failed = makeDispatcher({
    execute: async () => ({ ok: false, error: "private runtime details" })
  });
  assert.deepEqual(await failed.dispatcher.dispatch(request()), {
    executed: false,
    reason: "sandbox_execution_failed"
  });
});

test("rejects malformed or oversized sandbox results", async () => {
  const malformed = makeDispatcher({
    execute: async () => ({ ok: true, output: undefined })
  });
  assert.deepEqual(await malformed.dispatcher.dispatch(request()), {
    executed: false,
    reason: "sandbox_result_invalid"
  });

  const oversized = makeDispatcher({
    execute: async () => ({ ok: true, output: { text: "x".repeat(17 * 1024) } })
  });
  assert.deepEqual(await oversized.dispatcher.dispatch(request()), {
    executed: false,
    reason: "sandbox_result_invalid"
  });
});

test("requires both a permission gate and a separately injected executor", () => {
  assert.throws(() => createIsolatedExecutionDispatcher(), {
    name: "TypeError",
    message: "execution_dispatcher_configuration_invalid"
  });
  assert.throws(() => createIsolatedExecutionDispatcher({
    permissionGate: { authorize: async () => authorization }
  }), {
    name: "TypeError",
    message: "execution_dispatcher_configuration_invalid"
  });
});

test("fails closed when the authorization service is unavailable", async () => {
  const { dispatcher } = makeDispatcher({
    execute: async () => ({ ok: true, output: "should-not-run" })
  });
  const failing = createIsolatedExecutionDispatcher({
    permissionGate: { authorize: async () => { throw new Error("private"); } },
    sandboxExecutor: { execute: async () => ({ ok: true, output: null }) }
  });
  assert.deepEqual(await failing.dispatch(request()), {
    executed: false,
    reason: "authorization_unavailable"
  });
  assert.ok(dispatcher);
});
