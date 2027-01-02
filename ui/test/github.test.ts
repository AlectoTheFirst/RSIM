// The Git sources of the Settings page: the form fields, the body of a
// write and the webhook URL.
import { describe, expect, it } from "vitest";
import type { GithubSource } from "../src/api/types";
import { GITHUB_API, githubBody, githubFields, webhookUrl } from "../src/admin/github";

const source: GithubSource = {
  slug: "infra",
  repo: "example/network",
  branch: "trunk",
  scenarios_path: "net/scenarios",
  suites_path: "net/suites",
  include_prs: false,
  api_base: "https://github.example.com/api/v3",
  poll_seconds: 0,
  has_token: true,
  has_webhook_secret: false,
};

describe("Git sources", () => {
  it("a new source has the defaults and an edit has the values of the source", () => {
    const n = githubFields(null);
    expect(n).toMatchObject({ branch: "main", scenariosPath: "scenarios", suitesPath: "suites", includePrs: true, apiBase: GITHUB_API, pollSeconds: "300" });
    const e = githubFields(source);
    expect(e).toMatchObject({ slug: "infra", branch: "trunk", includePrs: false, pollSeconds: "0", token: "", webhookSecret: "" });
  });

  it("the body keeps a secret with an empty field and has no secret with no secret key", () => {
    const f = { ...githubFields(source), token: "t-1", webhookSecret: "" };
    const r = githubBody(f, true);
    expect(r.ok && r.body).toMatchObject({ repo: "example/network", token: "t-1", webhook_secret: null, poll_seconds: 0, include_prs: false });
    const both = { ...f, webhookSecret: "hook" };
    expect(githubBody(both, true)).toMatchObject({ ok: true, body: { token: "t-1", webhook_secret: "hook" } });
    expect(githubBody(both, false)).toMatchObject({ ok: true, body: { token: null, webhook_secret: null } });
  });

  it("a field that is not valid gives its error", () => {
    const f = githubFields(source);
    expect(githubBody({ ...f, slug: "Infra" }, true).ok).toBe(false);
    expect(githubBody({ ...f, repo: "network" }, true).ok).toBe(false);
    expect(githubBody({ ...f, pollSeconds: "10" }, true).ok).toBe(false);
    expect(githubBody({ ...f, pollSeconds: "30.5" }, true).ok).toBe(false);
    const empty = githubBody({ ...f, pollSeconds: "", caPem: "  " }, true);
    expect(empty.ok && [empty.body.poll_seconds, empty.body.ca_pem]).toEqual([300, null]);
  });

  it("the webhook URL is on the origin of the page", () => {
    expect(webhookUrl("https://rsim.example.net/", "infra")).toBe("https://rsim.example.net/v1/webhooks/github/infra");
  });
});
