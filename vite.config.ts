import { readFileSync } from "node:fs";
import { defineConfig } from "vite";

const host = process.env.TAURI_DEV_HOST;

// Versi tunggal dari package.json; disuntikkan ke frontend sebagai
// __APP_VERSION__ supaya label About tidak tertinggal saat bump versi.
const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf-8"));

export default defineConfig({
  clearScreen: false,
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
});
