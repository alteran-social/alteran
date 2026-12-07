import { afterAll } from "bun:test";
import { disposeTestEnvironments } from "./helpers/env";

// Preloaded by bunfig.toml. Under `bun test --isolate` this hook runs after
// every test file, which keeps one file's workerd processes from outliving it.
afterAll(disposeTestEnvironments);
