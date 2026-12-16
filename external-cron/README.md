# external-cron

GitHub Actions の `schedule` は混雑時に間引かれる（このリポジトリでは 2026 年 12 月の 1 週間で 30 分ごとの予定 336 回に対し 12 回、間隔は最大 21 時間）。
緊急案件の通知を遅らせないため、外部の cron から 30 分ごとに `workflow_dispatch` で `collect` を起動する。`collect.yml` の `schedule` は予備として残す。重なっても `concurrency: collect` で順番待ちになり、通知済み ID で二重通知は防がれる。

## トークン

外部から workflow_dispatch を呼ぶには認証が要る（Actions の `GITHUB_TOKEN` はジョブの中でしか使えない）。

- fine-grained personal access token（https://github.com/settings/personal-access-tokens/new）
- Repository access: `picnic-days/noroshi` のみ
- Permissions: **Actions: Read and write** のみ（Metadata: Read-only は自動で付く）
- 期限を決めて控えておく（切れると起動が止まる）

## A. cron-job.org（サーバ不要）

1. 新しい cron ジョブを作る
   - URL: `https://api.github.com/repos/picnic-days/noroshi/actions/workflows/collect.yml/dispatches`
   - 実行: 毎時 7 分・37 分（GitHub 側の 17・47 分とずらす）
   - Advanced → Request method: `POST`
   - Headers:
     - `Authorization: Bearer <トークン>`
     - `Accept: application/vnd.github+json`
     - `X-GitHub-Api-Version: 2022-11-28`
     - `Content-Type: application/json`
   - Request body: `{"ref":"main"}`
2. 「Test run」で HTTP 204 が返ることを確認する
3. 失敗時のメール通知を有効にしておく

トークンを第三者のサービスに預けることになる。権限は上のとおり Actions の起動などに限られ、コードや Secrets は読めない。

## B. 常時起動のサーバの crontab

```sh
# トークンは crontab に直接書かず、権限 600 のファイルに置く
install -m 600 /dev/null ~/.noroshi-token && printf '%s' '<トークン>' > ~/.noroshi-token

crontab -e
7,37 * * * * NOROSHI_DISPATCH_TOKEN=$(cat ~/.noroshi-token) /path/to/noroshi/external-cron/dispatch.sh >/dev/null 2>>~/noroshi-cron.log
```

ノート PC のようにスリープする端末では止まるので、常時起動のサーバで使う。

## 確認

Actions の実行一覧に `workflow_dispatch` の `collect` が 30 分ごとに並ぶこと。
