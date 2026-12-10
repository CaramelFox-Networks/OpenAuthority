import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["tests/**/*.ts"],
    // Shared test utilities, not test suites
    exclude: ["tests/helpers/**", "node_modules/**"],
    // No test reaches the network (see the file)
    setupFiles: ["tests/helpers/no-network.ts"],

    coverage: {
      provider: "v8",
      // Count every source file, including ones no test imports yet
      include: ["src/**/*.ts"],
      exclude: ["src/*/index.ts", "src/types.ts", "src/merkle/types.ts", "src/config/**"],
      reporter: ["text", "html"],
      // Near-complete coverage is enforced in CI. The few uncovered branches
      // are internal invariants that the public entry points guard first.
      thresholds: {
        lines: 99,
        functions: 100,
        branches: 98,
        statements: 99
      }
    }
  }
});