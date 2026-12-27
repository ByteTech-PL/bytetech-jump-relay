// Usage: node tools/sync-ui.mjs <path-to-ByteTech-kit> [--check]
import fs from "node:fs/promises";
import path from "node:path";
import {fileURLToPath} from "node:url";

const kit = process.argv[2];
if (!kit || kit.startsWith("--")) throw new Error("Provide the root of the ByteTech v9 kit");
const dir = fileURLToPath(new URL("../static/brand/", import.meta.url));
const read = async file => (await fs.readFile(file,"utf8")).replaceAll("\r\n","\n");
const source = name => read(path.join(kit,"07-Developer",name));
const controls = (await source("css/bytetech.css")).split("\n")
  .filter(line => /^\.bt-(button|input|field|card\{)|^\.bt-root :focus-visible/.test(line));
if (![".bt-card{",".bt-button{",".bt-field{",".bt-input{"].every(s => controls.some(line => line.startsWith(s)))) {
  throw new Error("Check the component selectors in the source kit");
}
const files = {
  "controls.css": controls.join("\n")+"\n@media(max-width:700px){.bt-card{padding:24px}}\n",
  "operations.css": await source("css/operations.css"),
  "edges.js": await source("css/edges.js"),
  "frame.css": await source("css/frame.css"),
  "frame.js": await source("css/frame.js"),
  "bytetech-c6-full.svg": await read(path.join(kit,"01-Logo/lockups/bytetech-horizontal-primary.svg")),
  "bytetech.tokens.css": await source("tokens/bytetech.tokens.css"),
};
for (const [file, text] of Object.entries(files)) {
  const local = path.join(dir,file);
  if (process.argv.includes("--check")) {
    if (await read(local) !== text) throw new Error("Out of sync: "+file);
  } else {
    await fs.writeFile(local,text);
  }
  console.log(file);
}
