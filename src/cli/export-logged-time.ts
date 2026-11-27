import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { renderLoggedTimePdf, type LoggedTimePdfInput } from "../logged-time-pdf.js";

const usage = `Usage: npm run export-pdf -- <input.json> <output.pdf>

Input JSON shape:
{
  "from": "2026-10-01",
  "to": "2026-10-31",
  "user": "Pravin Shewale",
  "generatedBy": "Pravin Shewale",
  "generatedAt": "2026-11-02T05:23:08Z",
  "rows": [
    { "date": "2026-10-01", "issueId": "372769", "key": "MJ-790",
      "summary": "Issue summary", "seconds": 28800 }
  ]
}
`;

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(usage);
    return;
  }
  const [inputPath, outputPath] = args;
  if (!inputPath || !outputPath) {
    process.stderr.write(usage);
    process.exitCode = 1;
    return;
  }

  const raw = await readFile(resolve(inputPath), "utf8");
  const parsed = JSON.parse(raw) as LoggedTimePdfInput;
  if (!parsed.from || !parsed.to) {
    throw new Error("Input JSON must include 'from' and 'to' dates (YYYY-MM-DD).");
  }

  const result = await renderLoggedTimePdf({ ...parsed, rows: parsed.rows ?? [] });
  const destination = resolve(outputPath);
  await writeFile(destination, result.buffer);

  console.log(
    JSON.stringify(
      {
        output: destination,
        suggestedFileName: result.fileName,
        days: result.dayCount,
        issues: result.issueCount,
        totalHours: result.totalSeconds / 3600,
      },
      null,
      2,
    ),
  );
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
