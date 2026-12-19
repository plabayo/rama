import { artifactInputs, manifest } from "./artifact-inputs.mjs";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const artifact = fileURLToPath(new URL("rama-js-engine.wasm", import.meta.url));
const checksum = fileURLToPath(new URL("rama-js-engine.wasm.sha256", import.meta.url));

const digest = createHash("sha256");
for await (const chunk of createReadStream(artifact)) {
  digest.update(chunk);
}

const expected = (await readFile(checksum, "utf8")).trim().split(/\s+/, 1)[0];
const actual = digest.digest("hex");
if (actual !== expected) {
  throw new Error(`rama-js-engine.wasm has sha256 ${actual}, expected ${expected}`);
}

const recorded = (await readFile(manifest, "utf8")).replaceAll("\r\n", "\n");
if (recorded !== await artifactInputs()) {
  throw new Error("Engine build inputs changed. Rebuild the patched component as described in README.md.");
}
