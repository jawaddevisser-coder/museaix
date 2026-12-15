// Compare locale key sets: en vs id (and backend exact maps).
// Usage: node scripts/check-locale-keys.mjs
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function keysOf(file, exportName) {
  const src = readFileSync(join(root, file), "utf8");
  const start = src.indexOf(exportName);
  if (start < 0) throw new Error(`${exportName} not found in ${file}`);
  const body = src.slice(start);
  const ends = [body.indexOf("\n} as const;"), body.indexOf("\n};")].filter((i) => i >= 0);
  const end = ends.length ? Math.min(...ends) : -1;
  const section = end >= 0 ? body.slice(0, end) : body;
  const keys = [];
  for (const line of section.split("\n")) {
    const m = line.match(/^\s*("(?:[^"\\]|\\.)*"):/);
    if (m) keys.push(JSON.parse(m[1]));
  }
  return keys;
}

function compare(label, a, b) {
  const setA = new Set(a);
  const setB = new Set(b);
  const missingInB = [...setA].filter((k) => !setB.has(k));
  const extraInB = [...setB].filter((k) => !setA.has(k));
  console.log(
    `${label}: en=${a.length} id=${b.length} missing-in-id=${missingInB.length} extra-in-id=${extraInB.length}`
  );
  for (const k of missingInB) console.log(`  MISSING in id: ${k}`);
  for (const k of extraInB) console.log(`  EXTRA in id: ${k}`);
  return missingInB.length + extraInB.length;
}

let problems = 0;
problems += compare(
  "locale",
  keysOf("src/locales/en.ts", "export const english"),
  keysOf("src/locales/id.ts", "export const indonesian")
);
problems += compare(
  "backend",
  keysOf("src/i18n.ts", "BACKEND_EXACT_EN"),
  keysOf("src/locales/id.ts", "export const backendExactId")
);
process.exit(problems === 0 ? 0 : 1);
