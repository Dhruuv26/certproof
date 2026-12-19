import "./tokens.css";
import "./style.css";
import { missingFeatures } from "./app/support";

const root = document.getElementById("app")!;
const missing = missingFeatures(globalThis as unknown as Record<string, unknown>);
// Feature check first, app code second: a browser that lacks something gets a clear screen instead of a blank page.
if (missing.length) void import("./app/unsupported").then((m) => m.showUnsupported(root, missing));
else void import("./boot").then((m) => m.boot(root)).catch((e) => {
  root.textContent = `KVIT Verify could not start: ${(e as Error).message}. Build ${__BUILD_ID__}.`;
});
