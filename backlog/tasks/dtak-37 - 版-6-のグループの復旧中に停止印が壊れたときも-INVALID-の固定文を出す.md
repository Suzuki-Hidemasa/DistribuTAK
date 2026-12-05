---
id: DTAK-37
title: 版 6 のグループの復旧中に停止印が壊れたときも INVALID の固定文を出す
status: Done
assignee: []
created_date: '2026-12-05 04:57'
updated_date: '2026-12-05 06:29'
labels:
  - storage
dependencies: []
priority: low
ordinal: 37000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-29（PR #68）の残り。版 5 の復旧中は INVALID の固定文を出して限定の口を閉じるようにしたが、版 6 のグループの復旧中に停止印が壊れたときは今も「保存がいっぱい」の系統の文になる（通信は止まり、直す前より悪くはない）。利用者の決定（2026-12-05）: ③（版 6 の復旧中）だけ揃える。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 版 6 のグループの復旧中に停止印が壊れたとき、INVALID の固定文が出て限定の口が閉じることを、直す前に落ちる試験で確かめている。停止印の検査は緩めない
- [x] #2 docs/04 §4.5 に書いてある
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05 PR #70 で main に入った。版 6 の復旧中・印が INVALID のとき、同じ印を立てて断る。プラグイン 1021 件・失敗 0。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
版 6 のグループの復旧中に停止印が壊れたときも INVALID の固定文を出して口を閉じるようにした（PR #70）。
<!-- SECTION:FINAL_SUMMARY:END -->
