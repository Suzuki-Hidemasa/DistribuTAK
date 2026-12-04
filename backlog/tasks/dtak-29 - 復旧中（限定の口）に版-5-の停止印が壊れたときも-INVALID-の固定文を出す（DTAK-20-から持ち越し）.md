---
id: DTAK-29
title: 復旧中（限定の口）に版 5 の停止印が壊れたときも INVALID の固定文を出す（DTAK-20 から持ち越し）
status: To Do
assignee: []
created_date: '2026-12-04 11:17'
labels: []
dependencies: []
priority: low
ordinal: 29000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-20（PR #40）では、通常の実行中と入り直しの仮の保存で版 5 の停止印の破損に気づいたとき、INVALID の固定文を出して通信の口を閉じるようにした。復旧中（request.recovery() の限定の口）では VersionSixStorage の hooks.active が prepareNetwork を通らず、印が立たないため、文は「保存がいっぱい」の系統になる（main より悪くはならない）。DTAK-20 のレビュー（Fable 5.2、2026-12-04）の推奨 2。利用者の決定（2026-12-04）: 別タスクにする。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 復旧中に版 5 の停止印が壊れたときの表示と口の扱いを決め、docs/04 §4.5 に書いてある
- [ ] #2 決めた動きを確かめる試験が、機能の欠如で落ちる形で先にある
- [ ] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->
