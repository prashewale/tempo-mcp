import type { McpServer } from "@modelcontextprotocol/server";
import { memorySkillFiles, SkillsExtension, type Skill, type SkillCatalog } from "@modelcontextprotocol/server/ext/skills";
import { SKILL_FILES } from "./generated/skill-files.js";

export const SKILL_INDEX_URI = "skill://index.json";

const skillCatalogPromise = SkillsExtension.load(memorySkillFiles(SKILL_FILES), {
  cacheHint: { ttlMs: 300000, cacheScope: "public" },
});

export interface SkillIndexEntry {
  name: string;
  description: string;
  uri: string;
}

export function buildSkillIndex(entries: readonly Skill[]): string {
  const skills: SkillIndexEntry[] = entries.map((entry) => ({
    name: entry.frontmatter.name,
    description: entry.frontmatter.description,
    uri: entry.uri,
  }));
  return JSON.stringify({ skills }, null, 2);
}

export function getSkillCatalog(): Promise<SkillCatalog> {
  return skillCatalogPromise;
}

/** Registers the lightweight discovery index requested by clients that read skill:// URIs directly. */
export function registerSkillIndexResource(server: McpServer, catalog: SkillCatalog): void {
  const index = buildSkillIndex(catalog.entries);
  server.registerResource(
    "skill-index",
    SKILL_INDEX_URI,
    {
      title: "Skill index",
      description: "Lightweight catalog of skills exposed over skill:// URIs",
      mimeType: "application/json",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "application/json",
          text: index,
        },
      ],
    }),
  );
}
