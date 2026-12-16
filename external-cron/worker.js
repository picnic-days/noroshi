// Cloudflare Workers の Cron Triggers から collect ワークフローを workflow_dispatch で起動する。
// GitHub Actions の schedule は混雑時に間引かれ、数時間〜1 日近く実行されないことがあるため。
//
// 必要なもの（wrangler で登録）:
//   secret GITHUB_TOKEN  : fine-grained PAT。対象リポジトリだけ、権限は Actions: Read and write のみ
//   vars   GITHUB_REPO   : "owner/repo"（wrangler.toml）
//   vars   WORKFLOW      : "collect.yml"（wrangler.toml）
//   vars   REF           : "main"（wrangler.toml）

async function dispatch(env) {
  const url = `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/${env.WORKFLOW}/dispatches`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "noroshi-cron",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ref: env.REF || "main" }),
  });
  if (res.status !== 204) {
    // 失敗を Cloudflare のログ（Cron Events）に残す
    throw new Error(`workflow_dispatch failed: ${res.status} ${await res.text()}`);
  }
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(dispatch(env));
  },
};
