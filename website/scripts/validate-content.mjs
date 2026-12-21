import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const websiteDir = path.resolve(import.meta.dirname, "..");
const src = path.join(websiteDir, "src");
const read = (...parts) => fs.readFileSync(path.join(src, ...parts), "utf8");
const generated = JSON.parse(read("data", "commands.generated.json"));
const demos = JSON.parse(read("data", "terminal-demos.json"));
const metadata = read("data", "commands.i18n.ts");

assert.equal(generated.public_count, generated.commands.length);
const rootNames = generated.commands.map(({ name }) => name);
const localizedRoot = [...metadata.matchAll(/^  (\w+): \{\n    category:/gm)].map(([, name]) => name);
assert.deepEqual(localizedRoot.sort(), rootNames.sort());
const childNames = generated.commands.flatMap((cmd) => cmd.subcommands.map(({ name }) => name));
const localizedChildren = [...metadata.matchAll(/^  "([^"]+)": \{ en:.*tr:/gm)]
  .map(([, name]) => name);
assert.deepEqual(localizedChildren.sort(), childNames.sort());

const ids = new Set();
for (const demo of demos) {
  assert.ok(!ids.has(demo.id) && demo.label.en && demo.label.tr && demo.category.en && demo.category.tr);
  ids.add(demo.id);
  const outputs = Array.isArray(demo.lines) ? [demo.lines] : [demo.lines.en, demo.lines.tr];
  for (const lines of outputs) assert.ok(lines.length && lines.every((line) => typeof line === "string"));
}

const examples = [
  ...demos.flatMap(({ command, trCommand }) => trCommand ? [command, trCommand] : [command]),
  ...[...metadata.matchAll(/^    example: "([^"]+)",/gm)].map(([, command]) => command),
];
execFileSync(process.env.PYTHON || "python3", [
  path.join(import.meta.dirname, "extract-cli-metadata.py"), "--check", "--check-examples",
], { cwd: websiteDir, input: JSON.stringify(examples), stdio: ["pipe", "inherit", "inherit"] });

const forbidden = [
  /Direction [ABC]\s*\/\//i, /pip install csl-ctfshitcli/i, /\/home\/macallan/i,
  /\b(?:TODO|TBD)\b/, /Lorem ipsum/i, /\b21[ -](?:public|genel|komut|command)/i,
];
let checkedFiles = 0;
for (const file of fs.readdirSync(src, { recursive: true })) {
  if (!/\.(ts|tsx|astro|json)$/.test(file)) continue;
  const content = read(file);
  for (const pattern of forbidden) assert.ok(!pattern.test(content), `${file}: ${pattern}`);
  checkedFiles += 1;
}

console.log(JSON.stringify({
  checkedFiles, publicCommandCount: rootNames.length, subcommandCount: childNames.length,
  bilingualDemos: demos.length, exampleCommandsChecked: examples.length, passed: true,
}, null, 2));
