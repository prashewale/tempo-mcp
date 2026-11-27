import assert from "node:assert/strict";
import test from "node:test";
import { skillEntry } from "@modelcontextprotocol/server/ext/skills";
import { SKILL_FILES } from "../src/generated/skill-files.js";
import { buildSkillIndex } from "../src/skills.js";

const prefix = "tempo-timesheet/";
const skillFiles = Object.fromEntries(
  Object.entries(SKILL_FILES)
    .filter(([path]) => path.startsWith(prefix))
    .map(([path, text]) => [path.slice(prefix.length), text]),
);

test("generated skill files form a valid MCP skill entry", async () => {
  const entry = await skillEntry("tempo-timesheet", skillFiles);

  assert.equal(entry.frontmatter.name, "tempo-timesheet");
  assert.match(String(entry.frontmatter.description), /Tempo/);
  assert.notEqual(entry.resources, "dynamic");
  if (entry.resources === "dynamic") return;

  assert.equal(entry.resources.length, 3);
  const manifest = entry.resources.find((resource) => resource.uri === "skill://tempo-timesheet/SKILL.md");
  assert.ok(manifest);
  assert.match(manifest.digest, /^sha256:[0-9a-f]{64}$/);
  assert.ok(manifest.size > 0);
  assert.ok(entry.resources.some((resource) => resource.uri === "skill://tempo-timesheet/references/workflow.md"));
  assert.ok(entry.resources.some((resource) => resource.uri === "skill://tempo-timesheet/references/pdf-export.md"));
});

test("skill://index.json exposes name, description, and uri", async () => {
  const entry = await skillEntry("tempo-timesheet", skillFiles);
  const index = JSON.parse(buildSkillIndex([entry]));

  assert.deepEqual(index.skills, [
    {
      name: "tempo-timesheet",
      description: entry.frontmatter.description,
      uri: "skill://tempo-timesheet/SKILL.md",
    },
  ]);
});
