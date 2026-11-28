import test from "node:test";
import assert from "node:assert/strict";

test("frontend demo package exposes required checks", async () => {
  const packageJson = await import("../package.json", { with: { type: "json" } });
  assert.equal(packageJson.default.scripts.build, "tsc -b && vite build");
  assert.equal(packageJson.default.scripts.test, "node --test tests/chat.test.mjs");
});
