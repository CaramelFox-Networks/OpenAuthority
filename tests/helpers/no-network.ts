/**
 * No test reaches the network. A test that calls a server stubs fetch itself
 * (vi.stubGlobal("fetch", ...)); anything else fails at once instead of
 * talking to the real service. Before this, tests that create checkpoints
 * without stubbing fetch submitted entries to the public Rekor log, which is
 * permanent, and waited on Rekor and the timestamp service, which made them
 * time out whenever either was slow.
 */
const offline = (async (input: RequestInfo | URL) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  throw new Error(`network disabled in tests: ${url}`);
}) as typeof fetch;

// Set once per test file, before it loads. vi.unstubAllGlobals() restores this, not the real fetch.
globalThis.fetch = offline;
