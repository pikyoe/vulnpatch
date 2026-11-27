// github.ts — GitHub REST client, repo-scoped.
// Real mode: fine-grained token (GITHUB_TOKEN), PR/issue only, never pushes
// to main, never merges. Mock mode (no token): writes the exact payload
// that WOULD have been sent to traces/mock-github/ so judges can verify
// the outcome with zero credentials and zero cost.

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface GitHubClientOpts {
  token?: string;
  mockDir?: string; // when set (or no token), mock mode
}

export interface PrResult {
  mode: "live" | "mock";
  number?: number;
  url: string;
  branch: string;
}

export interface IssueResult {
  mode: "live" | "mock";
  number?: number;
  url: string;
}

async function gh<T>(token: string, path: string, method: string, body?: unknown): Promise<T> {
  const res = await fetch(`https://api.github.com${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "vulnpatch/0.1.0",
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`GitHub ${method} ${path} -> ${res.status}: ${text.slice(0, 300)}`);
  }
  return res.json() as Promise<T>;
}

export class GitHubClient {
  private token?: string;
  private mockDir?: string;

  constructor(opts: GitHubClientOpts) {
    this.token = opts.token;
    this.mockDir = opts.mockDir;
  }

  get mode(): "live" | "mock" {
    return this.token ? "live" : "mock";
  }

  private mockWrite(kind: string, payload: unknown): string {
    const dir = this.mockDir ?? join(process.cwd(), "traces", "mock-github");
    mkdirSync(dir, { recursive: true });
    const file = join(dir, `${kind}-${Date.now()}.json`);
    writeFileSync(file, JSON.stringify(payload, null, 2) + "\n");
    return file;
  }

  /** Create a branch from the repo's default branch. Returns the branch name. */
  async createBranch(repo: string, branch: string): Promise<string> {
    if (this.mode === "mock") {
      this.mockWrite("branch", { repo, branch });
      return branch;
    }
    const repoInfo = await gh<{ default_branch: string }>(this.token!, `/repos/${repo}`, "GET");
    const ref = await gh<{ object: { sha: string } }>(this.token!, `/repos/${repo}/git/ref/heads/${repoInfo.default_branch}`, "GET");
    await gh(this.token!, `/repos/${repo}/git/refs`, "POST", { ref: `refs/heads/${branch}`, sha: ref.object.sha });
    return branch;
  }

  /** Commit file contents to a branch (creates/updates files via Contents API). */
  async commitFiles(repo: string, branch: string, files: { path: string; content: string }[], message: string): Promise<void> {
    for (const f of files) {
      if (this.mode === "mock") {
        this.mockWrite("commit", { repo, branch, path: f.path, message });
        continue;
      }
      let sha: string | undefined;
      try {
        const existing = await gh<{ sha: string }>(this.token!, `/repos/${repo}/contents/${f.path}?ref=${branch}`, "GET");
        sha = existing.sha;
      } catch {
        sha = undefined; // new file
      }
      await gh(this.token!, `/repos/${repo}/contents/${f.path}`, "PUT", {
        message,
        content: Buffer.from(f.content, "utf8").toString("base64"),
        branch,
        ...(sha ? { sha } : {}),
      });
    }
  }

  async openPullRequest(repo: string, head: string, base: string, title: string, body: string): Promise<PrResult> {
    if (this.mode === "mock") {
      const file = this.mockWrite("pull-request", { repo, head, base, title, body });
      return { mode: "mock", url: `mock://${file}`, branch: head };
    }
    const pr = await gh<{ number: number; html_url: string }>(this.token!, `/repos/${repo}/pulls`, "POST", {
      title, body, head, base,
    });
    return { mode: "live", number: pr.number, url: pr.html_url, branch: head };
  }

  async openIssue(repo: string, title: string, body: string): Promise<IssueResult> {
    if (this.mode === "mock") {
      const file = this.mockWrite("issue", { repo, title, body });
      return { mode: "mock", url: `mock://${file}` };
    }
    const issue = await gh<{ number: number; html_url: string }>(this.token!, `/repos/${repo}/issues`, "POST", { title, body });
    return { mode: "live", number: issue.number, url: issue.html_url };
  }
}
