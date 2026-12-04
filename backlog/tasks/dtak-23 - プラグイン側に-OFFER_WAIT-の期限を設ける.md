---
id: DTAK-23
title: プラグイン側に OFFER_WAIT の期限を設ける
status: Done
assignee: []
created_date: '2026-11-17 12:40'
updated_date: '2026-12-04 11:16'
labels:
  - enhancement
dependencies: []
references:
  - DTAK-9
ordinal: 23000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-9 第10回の調査で、プラグイン側に OFFER_WAIT の期限がないことが分かった（docs/04 §4.5「既知の限界・持ち越し」）。相手が応答しないとき待ちが終わらない恐れがある。期限の長さと、期限が切れたときの扱い（取り消し・再試行・表示）は、設計で決める。新しい暗号・形式は足さない。利用者の決定（2026-11-17）: 別タスクにする。着手は別の許可を待つ。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 期限の長さと切れたときの扱いを docs/04 に書き、レビューで必修の指摘が残っていない
- [x] #2 期限が切れる試験と、期限内に応答が来る試験が通る
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04 PR #37 で main に入った。利用者の決定: 期限は核の保留と同じ 600 秒で仮に固定、切れたら取り消して固定文、自動の再試行・再送・取消用の通信は足さない。実際には通信の鍵の作り直し（2 分）や切断（3 分）で既存の照合が先に取り消すのが通常で、そのときも OFFER_WAIT なら同じ固定文を出す（レビューの必修・推奨による）。プラグイン 805 件・失敗 0（1 回目は InitialManagementTest が負荷で 1 件落ち、再実行で通過）・lint エラー 0・NewApi 0。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
OFFER_WAIT に期限（仮に 600 秒）と固定文を足した（PR #37）。期限の試験・照合で取り消す試験・全試験・CI で確かめた。
<!-- SECTION:FINAL_SUMMARY:END -->
