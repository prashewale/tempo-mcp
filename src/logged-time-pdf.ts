import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const PdfDocument = require("pdfkit") as new (options?: PDFKit.PDFDocumentOptions) => PDFKit.PDFDocument;

const INK = "#172b4d";
const BORDER = "#dfe1e6";
const MUTED = "#6b778c";

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

const WI_WIDTH = 190;
const KEY_WIDTH = 95;
const LOGGED_WIDTH = 45;
const DAY_WIDTH = 29;
const HEADER_HEIGHT = 40;
const ROW_HEIGHT = 30;
const PAGE_PADDING = 24;
const TITLE_AREA_HEIGHT = 79;

export interface LoggedTimeRow {
  date: string;
  issueId: string;
  seconds: number;
  key?: string;
  summary?: string;
  type?: string;
  description?: string;
}

export interface LoggedTimePdfInput {
  from: string;
  to: string;
  rows: LoggedTimeRow[];
  generatedBy?: string;
  generatedAt?: string;
  user?: string;
  title?: string;
}

export interface LoggedTimePdfResult {
  buffer: Buffer;
  fileName: string;
  issueCount: number;
  dayCount: number;
  totalSeconds: number;
}

interface DayColumn {
  date: string;
  day: number;
  weekday: string;
}

interface IssueGroup {
  issueId: string;
  key: string;
  workItem: string;
  secondsByDate: Map<string, number>;
  totalSeconds: number;
}

/**
 * Renders a Tempo "Logged Time" report as a single-page PDF: one row per work
 * item and one column per calendar day in the requested range.
 */
export async function renderLoggedTimePdf(input: LoggedTimePdfInput): Promise<LoggedTimePdfResult> {
  validateRange(input.from, input.to);

  const days = enumerateDays(input.from, input.to);
  const groups = groupRows(input.rows, input.from, input.to);
  const issueCount = groups.length;
  const tableWidth = WI_WIDTH + KEY_WIDTH + LOGGED_WIDTH + days.length * DAY_WIDTH;
  const pageWidth = tableWidth + PAGE_PADDING * 2;
  const pageHeight =
    PAGE_PADDING + TITLE_AREA_HEIGHT + HEADER_HEIGHT + (issueCount + 1) * ROW_HEIGHT + PAGE_PADDING;

  const doc = new PdfDocument({
    size: [pageWidth, pageHeight],
    margins: { top: 0, bottom: 0, left: 0, right: 0 },
    info: {
      Title: input.title ?? "Logged Time",
      Author: input.generatedBy ?? "Tempo",
      Creator: "tempo-mcp",
    },
  });

  const chunks: Buffer[] = [];
  doc.on("data", (chunk: Buffer | Uint8Array) => chunks.push(Buffer.from(chunk)));
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });

  drawHeader(doc, input, days.length);
  const tableTop = PAGE_PADDING + TITLE_AREA_HEIGHT;
  drawGrid(doc, groups, days, tableTop);

  doc.end();
  const buffer = await done;

  return {
    buffer,
    fileName: buildFileName(input, days),
    issueCount,
    dayCount: days.length,
    totalSeconds: groups.reduce((sum, group) => sum + group.totalSeconds, 0),
  };
}

function validateRange(from: string, to: string): void {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to)) {
    throw new Error("from and to must be YYYY-MM-DD dates.");
  }
  if (from > to) {
    throw new Error("from must be on or before to.");
  }
}

function enumerateDays(from: string, to: string): DayColumn[] {
  const result: DayColumn[] = [];
  const cursor = new Date(`${from}T00:00:00Z`);
  const end = new Date(`${to}T00:00:00Z`);
  while (cursor <= end) {
    result.push({
      date: cursor.toISOString().slice(0, 10),
      day: cursor.getUTCDate(),
      weekday: WEEKDAYS[cursor.getUTCDay()],
    });
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return result;
}

function groupRows(rows: LoggedTimeRow[], from: string, to: string): IssueGroup[] {
  const byIssue = new Map<string, IssueGroup>();
  for (const row of rows) {
    if (!row.date || row.date < from || row.date > to) continue;
    const issueId = String(row.issueId);
    let group = byIssue.get(issueId);
    if (!group) {
      group = {
        issueId,
        key: row.key ?? "",
        workItem: row.summary || row.key || row.description || `Issue ${issueId}`,
        secondsByDate: new Map(),
        totalSeconds: 0,
      };
      byIssue.set(issueId, group);
    }
    if (!group.key && row.key) group.key = row.key;
    if (row.summary && (group.workItem === `Issue ${issueId}` || !group.workItem)) {
      group.workItem = row.summary;
    }
    const seconds = Number.isFinite(row.seconds) ? row.seconds : 0;
    group.secondsByDate.set(row.date, (group.secondsByDate.get(row.date) ?? 0) + seconds);
    group.totalSeconds += seconds;
  }

  return [...byIssue.values()].sort((a, b) => {
    const byKey = a.key.localeCompare(b.key, undefined, { numeric: true });
    return byKey !== 0 ? byKey : a.workItem.localeCompare(b.workItem);
  });
}

function drawHeader(doc: PDFKit.PDFDocument, input: LoggedTimePdfInput, dayCount: number): void {
  const title = input.title ?? "Logged Time";
  doc.font("Helvetica").fontSize(20).fillColor(INK);
  doc.text(title, PAGE_PADDING, PAGE_PADDING, { lineBreak: false });

  const genTop = PAGE_PADDING + 29;
  drawGeneratedIcon(doc, PAGE_PADDING, genTop + 1);
  const generatedAt = formatGeneratedAt(input.generatedAt);
  const generatedBy = input.generatedBy ?? "Tempo";
  const genText = generatedAt ? `Generated by ${generatedBy} on ${generatedAt}` : `Generated by ${generatedBy}`;
  doc.font("Helvetica").fontSize(11).fillColor(MUTED);
  doc.text(fitText(doc, genText, 520, 11), PAGE_PADDING + 22, genTop, { lineBreak: false });
  doc.moveTo(PAGE_PADDING + 22, genTop + 14).lineTo(PAGE_PADDING + 22 + 520, genTop + 14);
  doc.lineWidth(0.5).strokeColor(BORDER).stroke();

  const rangeTop = genTop + 24;
  const user = input.user ?? generatedBy;
  const rangeText = `${formatRange(input.from, input.to)} · ${user} · ${dayCount} days`;
  doc.font("Helvetica").fontSize(13).fillColor(INK);
  doc.text(fitText(doc, rangeText, 900, 13), PAGE_PADDING, rangeTop, { lineBreak: false });
}

function drawGeneratedIcon(doc: PDFKit.PDFDocument, x: number, y: number): void {
  const size = 12;
  doc.circle(x + size / 2, y + size / 2, size / 2).fillColor(INK).fill();
  doc.lineWidth(1.5)
    .strokeColor("#ffffff")
    .moveTo(x + 3.5, y + 6)
    .lineTo(x + 5.5, y + 8)
    .lineTo(x + 8.5, y + 4)
    .stroke();
}

function drawGrid(
  doc: PDFKit.PDFDocument,
  groups: IssueGroup[],
  days: DayColumn[],
  tableTop: number,
): void {
  const tableWidth = WI_WIDTH + KEY_WIDTH + LOGGED_WIDTH + days.length * DAY_WIDTH;
  const rowCount = groups.length;
  const tableBottom = tableTop + HEADER_HEIGHT + (rowCount + 1) * ROW_HEIGHT;

  doc.lineWidth(1).strokeColor(BORDER);
  const horizontalLines = [tableTop, tableTop + HEADER_HEIGHT];
  for (let i = 1; i <= rowCount; i += 1) {
    horizontalLines.push(tableTop + HEADER_HEIGHT + i * ROW_HEIGHT);
  }
  horizontalLines.push(tableBottom);
  for (const y of horizontalLines) {
    const offset = y === tableTop || y === tableBottom ? 0 : 0.5;
    doc.moveTo(PAGE_PADDING, y + offset).lineTo(PAGE_PADDING + tableWidth, y + offset).stroke();
  }

  const xBoundaries = [PAGE_PADDING];
  let x = PAGE_PADDING;
  for (const width of [WI_WIDTH, KEY_WIDTH, LOGGED_WIDTH, ...days.map(() => DAY_WIDTH)]) {
    x += width;
    xBoundaries.push(x);
  }
  for (const boundary of xBoundaries) {
    doc.moveTo(boundary + 0.5, tableTop).lineTo(boundary + 0.5, tableBottom).stroke();
  }

  drawHeaderRow(doc, days, tableTop);
  groups.forEach((group, index) => {
    drawIssueRow(doc, group, days, tableTop + HEADER_HEIGHT + index * ROW_HEIGHT);
  });
  drawTotalRow(doc, groups, days, tableTop + HEADER_HEIGHT + rowCount * ROW_HEIGHT);
}

function drawHeaderRow(doc: PDFKit.PDFDocument, days: DayColumn[], top: number): void {
  drawCellText(doc, "Work Item", PAGE_PADDING, top, WI_WIDTH, HEADER_HEIGHT, {
    bold: true,
    align: "left",
    padding: 8,
  });
  drawCellText(doc, "Key", PAGE_PADDING + WI_WIDTH, top, KEY_WIDTH, HEADER_HEIGHT, { bold: true });
  drawCellText(doc, "Logged", PAGE_PADDING + WI_WIDTH + KEY_WIDTH, top, LOGGED_WIDTH, HEADER_HEIGHT, {
    bold: true,
  });

  days.forEach((day, index) => {
    const x = PAGE_PADDING + WI_WIDTH + KEY_WIDTH + LOGGED_WIDTH + index * DAY_WIDTH;
    doc.font("Helvetica-Bold").fontSize(9).fillColor(INK);
    doc.text(String(day.day), x, top + 6, { width: DAY_WIDTH, align: "center", lineBreak: false });
    doc.text(day.weekday, x, top + 21, { width: DAY_WIDTH, align: "center", lineBreak: false });
  });
}

function drawIssueRow(
  doc: PDFKit.PDFDocument,
  group: IssueGroup,
  days: DayColumn[],
  top: number,
): void {
  drawCellText(doc, group.workItem, PAGE_PADDING, top, WI_WIDTH, ROW_HEIGHT, {
    bold: true,
    align: "left",
    padding: 8,
  });
  drawCellText(doc, group.key, PAGE_PADDING + WI_WIDTH, top, KEY_WIDTH, ROW_HEIGHT, {});
  drawCellText(
    doc,
    formatHours(group.totalSeconds),
    PAGE_PADDING + WI_WIDTH + KEY_WIDTH,
    top,
    LOGGED_WIDTH,
    ROW_HEIGHT,
    {},
  );
  days.forEach((day, index) => {
    const x = PAGE_PADDING + WI_WIDTH + KEY_WIDTH + LOGGED_WIDTH + index * DAY_WIDTH;
    drawCellText(doc, formatHours(group.secondsByDate.get(day.date)), x, top, DAY_WIDTH, ROW_HEIGHT, {});
  });
}

function drawTotalRow(
  doc: PDFKit.PDFDocument,
  groups: IssueGroup[],
  days: DayColumn[],
  top: number,
): void {
  const totalSeconds = groups.reduce((sum, group) => sum + group.totalSeconds, 0);
  drawCellText(doc, "Total", PAGE_PADDING, top, WI_WIDTH, ROW_HEIGHT, {
    bold: true,
    align: "left",
    padding: 8,
  });
  drawCellText(doc, "", PAGE_PADDING + WI_WIDTH, top, KEY_WIDTH, ROW_HEIGHT, { bold: true });
  drawCellText(
    doc,
    formatHours(totalSeconds),
    PAGE_PADDING + WI_WIDTH + KEY_WIDTH,
    top,
    LOGGED_WIDTH,
    ROW_HEIGHT,
    { bold: true },
  );
  days.forEach((day, index) => {
    const seconds = groups.reduce((sum, group) => sum + (group.secondsByDate.get(day.date) ?? 0), 0);
    const x = PAGE_PADDING + WI_WIDTH + KEY_WIDTH + LOGGED_WIDTH + index * DAY_WIDTH;
    drawCellText(doc, formatHours(seconds), x, top, DAY_WIDTH, ROW_HEIGHT, { bold: true });
  });
}

function drawCellText(
  doc: PDFKit.PDFDocument,
  value: string,
  x: number,
  y: number,
  width: number,
  height: number,
  opts: { bold?: boolean; align?: "center" | "left"; padding?: number; fontSize?: number },
): void {
  const fontSize = opts.fontSize ?? 9;
  const font = opts.bold ? "Helvetica-Bold" : "Helvetica";
  doc.font(font).fontSize(fontSize).fillColor(INK);
  if (!value) return;

  const usableWidth = width - 2 * (opts.padding ?? 2);
  const text = fitText(doc, value, usableWidth, fontSize);
  const textWidth = doc.widthOfString(text);
  const textX = opts.align === "left" ? x + (opts.padding ?? 2) : x + (width - textWidth) / 2;
  const textY = y + (height - fontSize) / 2 - 1;
  doc.text(text, textX, textY, { lineBreak: false });
}

function fitText(doc: PDFKit.PDFDocument, value: string, maxWidth: number, fontSize: number): string {
  const ascii = toAscii(value);
  doc.fontSize(fontSize);
  if (doc.widthOfString(ascii) <= maxWidth) return ascii;
  let result = ascii;
  while (result.length > 1 && doc.widthOfString(`${result}...`) > maxWidth) {
    result = result.slice(0, -1);
  }
  return `${result}...`;
}

// Standard PDF fonts do not reliably encode non-ASCII punctuation, so keep the
// report to printable ASCII while preserving readable equivalents.
function toAscii(value: string): string {
  return value
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u00b7/g, "|")
    .replace(/[^\x20-\x7e]/g, "");
}

function formatHours(seconds?: number): string {
  if (!seconds || seconds <= 0) return "";
  const hours = seconds / 3600;
  const rounded = Math.round(hours * 100) / 100;
  return `${Number.isInteger(rounded) ? rounded : rounded.toFixed(2)}h`;
}

function formatRange(from: string, to: string): string {
  const start = new Date(`${from}T00:00:00Z`);
  const end = new Date(`${to}T00:00:00Z`);
  const startMonth = MONTHS[start.getUTCMonth()];
  const endMonth = MONTHS[end.getUTCMonth()];
  if (start.getUTCFullYear() === end.getUTCFullYear() && start.getUTCMonth() === end.getUTCMonth()) {
    return `${startMonth} ${start.getUTCDate()} – ${end.getUTCDate()}, ${end.getUTCFullYear()}`;
  }
  if (start.getUTCFullYear() === end.getUTCFullYear()) {
    return `${startMonth} ${start.getUTCDate()} – ${endMonth} ${end.getUTCDate()}, ${end.getUTCFullYear()}`;
  }
  return `${startMonth} ${start.getUTCDate()}, ${start.getUTCFullYear()} – ${endMonth} ${end.getUTCDate()}, ${end.getUTCFullYear()}`;
}

function formatGeneratedAt(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const month = MONTHS[date.getUTCMonth()];
  const day = date.getUTCDate();
  const hours = date.getUTCHours();
  const minutes = String(date.getUTCMinutes()).padStart(2, "0");
  return `${month} ${day}, ${date.getUTCFullYear()} at ${hours}:${minutes} UTC`;
}

function buildFileName(input: LoggedTimePdfInput, days: DayColumn[]): string {
  const end = new Date(`${input.to}T00:00:00Z`);
  const month = MONTHS[end.getUTCMonth()];
  const who = (input.user ?? input.generatedBy ?? "Timesheet").replace(/[^a-z0-9]+/gi, "_").replace(/_+/g, "_");
  void days;
  return `${who}_Timesheet_${month}_${end.getUTCFullYear()}.pdf`;
}
