import { copyFile, mkdir } from "node:fs/promises";

await mkdir("src/ui", { recursive: true });
await copyFile("dist/src/ui/layout.js", "src/ui/layout.js");
await copyFile("dist/src/ui/pages.js", "src/ui/pages.js");
