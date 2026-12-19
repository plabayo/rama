// Keep release verification independent of npm packages and the C++ toolchain.
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";

export const manifest = new URL("rama-js-engine.inputs.sha256", import.meta.url);

export async function artifactInputs() {
  const sources = (await readdir(new URL(".", import.meta.url))).filter((name) =>
    /\.(h|cpp|cmake|wit|mozconfig|patch)$/.test(name),
  );
  sources.push(
    "build.mjs",
    "sync-bindings.mjs",
    "runtime.js",
    "package-lock.json",
    "weval-disabled/index.js",
    "weval-disabled/package.json",
  );
  const lines = [];
  for (const file of sources.sort()) {
    const source = await readFile(new URL(file, import.meta.url), "utf8");
    const hash = createHash("sha256").update(source.replaceAll("\r\n", "\n")).digest("hex");
    lines.push(hash + "  " + file);
  }
  return lines.join("\n") + "\n";
}
