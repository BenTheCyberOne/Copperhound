// The repository's docs/*.md, bundled into the web build so Help works on
// air-gapped installs. Each document is its own chunk, loaded when opened.

const raw = import.meta.glob<string>("../../../docs/*.md", { query: "?raw", import: "default" });
const shots = import.meta.glob<string>("../../../docs/screenshots/*.png", { query: "?url", import: "default", eager: true });

export interface DocInfo {
  file: string;
  title: string;
  /** One line: what it is for. */
  about: string;
}

/** The documents Help lists, in this order; others stay reachable through links. */
export const DOCS: DocInfo[] = [
  { file: "USER_GUIDE.md", title: "User guide", about: "Every page of the app, and your first 15 minutes" },
  { file: "CHQL.md", title: "Query language (CHQL)", about: "Syntax, functions and what differs from Cypher" },
  { file: "EDGES.md", title: "Relationships (edges)", about: "What each edge means, how it is abused and fixed" },
  { file: "DATA.md", title: "Data and collectors", about: "What to collect and what each source adds" },
  { file: "API.md", title: "REST API", about: "Endpoints, tokens and examples" },
  { file: "DEPLOYMENT.md", title: "Deployment", about: "Install, TLS, SSO, backups, high availability" },
  { file: "UPGRADING.md", title: "Upgrading", about: "What changes between versions" },
];

const key = (file: string) => Object.keys(raw).find((k) => k.endsWith(`/${file}`));

export function hasDoc(file: string): boolean {
  return key(file) !== undefined;
}

export function docTitle(file: string): string {
  return DOCS.find((d) => d.file === file)?.title ?? file.replace(/\.md$/, "").replace(/_/g, " ");
}

/** The document's Markdown, or null when it isn't bundled. */
export async function loadDoc(file: string): Promise<string | null> {
  const k = key(file);
  return k ? raw[k]!() : null;
}

/** URL of a screenshot the docs reference (`screenshots/data.png`). */
export function docImage(src: string): string | undefined {
  const name = src.split("/").pop();
  const k = Object.keys(shots).find((p) => p.endsWith(`/screenshots/${name}`));
  return k ? shots[k] : undefined;
}
