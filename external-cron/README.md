# external-cron

GitHub Actions の `schedule` は混雑時に間引かれる（このリポジトリでは 2026 年 12 月の 1 週間で 30 分ごとの予定 336 回に対し 12 回、間隔は最大 21 時間）。
緊急案件の通知を遅らせないため、AWS の EventBridge Scheduler から 30 分ごとに Lambda を呼び、`workflow_dispatch` で `collect` を起動する。`collect.yml` の `schedule` は予備として残す。重なっても `concurrency: collect` で順番待ちになり、通知済み ID で二重通知は防がれる。

```
EventBridge Scheduler（毎時 7・37 分 UTC）→ Lambda noroshi-dispatch → GitHub API workflow_dispatch → collect
                                               ↑ トークンは SSM Parameter Store（SecureString）
```

すべて [`template.yaml`](template.yaml)（CloudFormation、コードは埋め込み）にある。サーバは不要。

## 費用

Lambda・EventBridge Scheduler とも月 1,440 回なら無料枠内。SSM Parameter Store の標準パラメータも無料。CloudWatch Logs は 14 日で消える設定で、ほぼ 0。

## 1. GitHub のトークン

外部から workflow_dispatch を呼ぶには認証が要る（Actions の `GITHUB_TOKEN` はジョブの中でしか使えない）。

- fine-grained personal access token（https://github.com/settings/personal-access-tokens/new）
- Repository access: `picnic-days/noroshi` のみ
- Permissions: **Actions: Read and write** のみ（Metadata: Read-only は自動で付く）
- 期限を決めて控えておく（切れると起動が止まる）

## 2. トークンを SSM に入れる

CloudFormation は SecureString を作れないので、先に手で入れる。リージョンは以降のコマンドと揃える。

```sh
export AWS_REGION=ap-northeast-1
aws ssm put-parameter --name /noroshi/github-dispatch-token --type SecureString --value '<トークン>'
```

シェルの履歴に残したくなければ、`--value "$(cat)"` にして標準入力から貼る。トークンを更新するときは `--overwrite` を付けて同じコマンド。

## 3. デプロイ

```sh
aws cloudformation deploy \
  --stack-name noroshi-dispatch \
  --template-file external-cron/template.yaml \
  --capabilities CAPABILITY_IAM
```

## 4. 確認

```sh
aws lambda invoke --function-name noroshi-dispatch /dev/stdout   # {"status": 204} なら成功
```

GitHub の Actions 一覧に `workflow_dispatch` の `collect` が 30 分ごとに並ぶこと。失敗は CloudWatch Logs の `/aws/lambda/noroshi-dispatch` に出る（403 ならトークンの権限か期限）。

## 削除

```sh
aws cloudformation delete-stack --stack-name noroshi-dispatch
aws ssm delete-parameter --name /noroshi/github-dispatch-token
```
