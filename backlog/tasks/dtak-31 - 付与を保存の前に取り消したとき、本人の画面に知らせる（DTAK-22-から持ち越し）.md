---
id: DTAK-31
title: 付与を保存の前に取り消したとき、本人の画面に知らせる（DTAK-22 から持ち越し）
status: Done
assignee: []
created_date: '2026-12-04 14:55'
updated_date: '2026-12-04 19:51'
labels: []
dependencies: []
priority: low
ordinal: 31000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-22（PR #36）で、保存の前に付与が失敗したときは付与を取り消す（LanController.saveGrantedAdministration の catch）。このとき本人の画面には何も出ない（message も refreshManagement も触らない）。DTAK-22 のレビュー（Fable 5.2、2026-12-04）の推奨。利用者の決定（2026-12-04）: 新しいタスクにする。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 取り消したときの固定文（既存の文の型に合わせ、秘密・識別子を入れない）を決め、docs/04 §4.5 に書いてある
- [x] #2 固定文が出ることを確かめる試験が、機能の欠如で落ちる形で先にある
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05 PR #51 で main に入った。文面「管理者の権限を受け取れなかったため、操作を取り消しました」（直接の受信でも再試行でも出す。付け直しは DTAK-30 で未決なのでやり直しは促さない）。直す前に新しい試験 4 件が落ちた。プラグイン 873 件・失敗 0・lint 0・NewApi 0。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
付与を保存の前に取り消したとき、本人の画面に固定文を出すようにした（PR #51）。先に落ちる試験・全試験・CI で確かめた。
<!-- SECTION:FINAL_SUMMARY:END -->
