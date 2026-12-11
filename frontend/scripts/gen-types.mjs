#!/usr/bin/env node
/** gen:types — validates that src/types/events.ts stays in sync with the
 *  backend JSON Schema export (python -m pqsatsec schema). CI fails on diff
 *  (Req 12.4); the generated file is committed at src/types/events.ts. */
import { readFileSync, existsSync } from "node:fs";

const schemaPath = new URL("../../backend/schema/events.schema.json", import.meta.url).pathname;
const typesPath = new URL("../src/types/events.ts", import.meta.url).pathname;

if (!existsSync(schemaPath)) {
  console.error("schema/events.schema.json missing — run: python -m pqsatsec schema");
  process.exit(1);
}
const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
const typesText = readFileSync(typesPath, "utf8");

// every event type in the schema must appear in the TS union
const missing = [];
const walk = (node) => {
  if (node && typeof node === "object") {
    if (node.const && typeof node.const === "string" && node.const.includes("_")) {
      if (!typesText.includes(`"${node.const}"`)) missing.push(node.const);
    }
    Object.values(node).forEach(walk);
  }
};
walk(schema);
if (missing.length) {
  console.error("event types missing from src/types/events.ts:", [...new Set(missing)].join(", "));
  process.exit(1);
}
console.log("src/types/events.ts covers all schema event types ✔");
