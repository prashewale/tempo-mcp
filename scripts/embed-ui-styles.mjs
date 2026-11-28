import { mkdir, readFile, writeFile } from "node:fs/promises";

const css = await readFile("src/generated/ui.css", "utf8");
await mkdir("src/generated", { recursive: true });
await writeFile("src/generated/ui-styles.ts", `export const UI_STYLES = ${JSON.stringify(css)};\n`);
