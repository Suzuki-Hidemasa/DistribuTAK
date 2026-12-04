---
id: DTAK-31
title: 付与を保存の前に取り消したとき、本人の画面に知らせる（DTAK-22 から持ち越し）
status: To Do
assignee: []
created_date: '2026-12-04 14:55'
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
- [ ] #1 取り消したときの固定文（既存の文の型に合わせ、秘密・識別子を入れない）を決め、docs/04 §4.5 に書いてある
- [ ] #2 固定文が出ることを確かめる試験が、機能の欠如で落ちる形で先にある
- [ ] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->
