# external-cron

GitHub Actions の `schedule` は混雑時に間引かれる（このリポジトリでは 2026 年 12 月の 1 週間で 30 分ごとの予定 336 回に対し 12 回、間隔は最大 21 時間）。
緊急案件の通知を遅らせないため、外部の cron から `workflow_dispatch` で `collect` を起動する。`collect.yml` の `schedule` は予備として残す。

## A. Cloudflare Workers（推奨）

トークンを Cloudflare の Secret に置け、Cron Triggers は無料プランで使える。

1. GitHub で fine-grained personal access token を作る
   - Repository access: `picnic-days/noroshi` のみ
   - Permissions: **Actions: Read and write**（他は不要）
   - 期限を決めて控えておく（切れると起動が止まる）
2. デプロイ
   ```sh
   cd external-cron
   npx wrangler login
   npx wrangler secret put GITHUB_TOKEN   # 1 のトークンを貼る
   npx wrangler deploy
   ```
3. 確認: Cloudflare ダッシュボードの Worker → Settings → Triggers で cron を確認し、
   Actions の実行一覧に `workflow_dispatch` の実行が 30 分ごとに並ぶことを見る

ローカルで試す: `npx wrangler dev --test-scheduled` を起動し、`curl "http://localhost:8787/__scheduled?cron=7+*+*+*+*"`。

## B. cron-job.org（コード不要）

1. 上と同じトークンを作る
2. 新しい cron ジョブを作る
   - URL: `https://api.github.com/repos/picnic-days/noroshi/actions/workflows/collect.yml/dispatches`
   - 実行: 毎時 7 分・37 分
   - Advanced → Request method: `POST`
   - Headers: `Authorization: Bearer <トークン>`、`Accept: application/vnd.github+json`、`X-GitHub-Api-Version: 2022-11-28`
   - Request body: `{"ref":"main"}`
   - 成功は HTTP 204

トークンを第三者のサービスに預けることになる点は A より劣る。
