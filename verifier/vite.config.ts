import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  if (command === "build" && mode === "production" && !/^[0-9a-f]{64}$/.test(env.VITE_ROOT_PUB ?? ""))
    throw new Error("Set VITE_ROOT_PUB to the college root public key (64 hex characters) before building.");
  return {
    base: "./",
    define: { __BUILD_ID__: JSON.stringify(new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC") },
    // VITE_SELFTEST=1 also builds selftest.html (speed and scan-timing page for real-device measurements)
    build: { target: "es2022", outDir: "dist", assetsInlineLimit: 0, sourcemap: false,
      ...(env.VITE_SELFTEST === "1" ? { rollupOptions: { input: { main: "index.html", selftest: "selftest.html" } } } : {}) },
    test: { include: ["tests/**/*.test.ts"] },
  };
});
