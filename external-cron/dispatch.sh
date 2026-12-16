#!/bin/sh
# collect ワークフローを workflow_dispatch で起動する。crontab などから 30 分ごとに呼ぶ。
# 必要: 環境変数 NOROSHI_DISPATCH_TOKEN（fine-grained PAT。対象リポジトリのみ、Actions: Read and write のみ）
# 任意: NOROSHI_REPO（既定 picnic-days/noroshi）、NOROSHI_REF（既定 main）
set -eu
: "${NOROSHI_DISPATCH_TOKEN:?NOROSHI_DISPATCH_TOKEN is not set}"
repo="${NOROSHI_REPO:-picnic-days/noroshi}"
ref="${NOROSHI_REF:-main}"

status=$(curl -sS -o /dev/stderr -w '%{http_code}' -X POST \
  -H "Authorization: Bearer ${NOROSHI_DISPATCH_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  -H "Content-Type: application/json" \
  "https://api.github.com/repos/${repo}/actions/workflows/collect.yml/dispatches" \
  -d "{\"ref\":\"${ref}\"}")

if [ "$status" != "204" ]; then
  echo "workflow_dispatch failed: HTTP $status" >&2
  exit 1
fi
