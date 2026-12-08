// The Git sources of the Settings page as data: the fields of the form,
// the body of a write and the webhook URL.
import type { GithubSource, GithubSourcePut } from "../api/types";

/** The text of each field of the form of a Git source. */
export interface GithubFields {
  slug: string;
  repo: string;
  branch: string;
  scenariosPath: string;
  suitesPath: string;
  includePrs: boolean;
  apiBase: string;
  caPem: string;
  pollSeconds: string;
  token: string;
  webhookSecret: string;
}

export const GITHUB_API = "https://api.github.com";

/** The fields of the source `s`, or of a new source. The secret fields are empty. */
export function githubFields(s: GithubSource | null): GithubFields {
  return {
    slug: s?.slug ?? "",
    repo: s?.repo ?? "",
    branch: s?.branch ?? "main",
    scenariosPath: s?.scenarios_path ?? "scenarios",
    suitesPath: s?.suites_path ?? "suites",
    includePrs: s?.include_prs ?? true,
    apiBase: s?.api_base ?? GITHUB_API,
    caPem: s?.ca_pem ?? "",
    pollSeconds: String(s?.poll_seconds ?? 300),
    token: "",
    webhookSecret: "",
  };
}

const SLUG = /^[a-z0-9-]{1,63}$/;
const REPO = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;

/**
 * The body of a write of the fields `f`, or the error of a field. With no
 * secret key the body has no token and no webhook secret. An empty secret
 * field keeps the stored secret.
 */
export function githubBody(f: GithubFields, secrets: boolean): { ok: true; body: GithubSourcePut } | { ok: false; error: string } {
  if (!SLUG.test(f.slug)) return { ok: false, error: "the slug has 1 to 63 lower-case letters, digits and '-'" };
  const repo = f.repo.trim();
  if (!REPO.test(repo)) return { ok: false, error: "the repository is <owner>/<name>" };
  const poll = f.pollSeconds.trim() === "" ? 300 : Number(f.pollSeconds);
  if (!Number.isInteger(poll) || !(poll === 0 || (poll >= 30 && poll <= 86400))) {
    return { ok: false, error: "the poll interval is 0 or 30 to 86400 seconds" };
  }
  const text = (v: string) => (v.trim() === "" ? null : v.trim());
  return {
    ok: true,
    body: {
      repo,
      branch: text(f.branch),
      scenarios_path: text(f.scenariosPath),
      suites_path: text(f.suitesPath),
      include_prs: f.includePrs,
      api_base: text(f.apiBase),
      ca_pem: text(f.caPem),
      poll_seconds: poll,
      token: secrets && f.token !== "" ? f.token : null,
      webhook_secret: secrets && f.webhookSecret !== "" ? f.webhookSecret : null,
    },
  };
}

/** The URL of the webhook of the source `slug` on the origin `origin`. */
export function webhookUrl(origin: string, slug: string): string {
  return `${origin.replace(/\/+$/, "")}/v1/webhooks/github/${encodeURIComponent(slug)}`;
}
