---
id: DTAK-30
title: 付与が保存の前に取り消され、一覧に BOUND で載るが秘密を持たない本人を管理者に付け直す手順（DTAK-22 から持ち越し）
status: To Do
assignee: []
created_date: '2026-12-04 14:55'
labels: []
dependencies: []
priority: low
ordinal: 30000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-22（PR #36）で、付与の再送で後続の一覧が届いて保存の前に付与が失敗したときは、付与を取り消し保持役を止めないようにした。このとき本人は管理者の一覧に BOUND で載るが、管理者の秘密は消えている。核の approve は同じメンバーの BOUND が一覧にある場合を断るので、付け直す手順が無い。DTAK-22 のレビュー（Fable 5.2、2026-12-04）の推奨。利用者の決定（2026-12-04）: 新しいタスクにする。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 付け直す手順（一覧から外して付け直す・別の手段など）を決め、docs/04 §4.5 に書いてある
- [ ] #2 決めた動きを確かめる試験が、機能の欠如で落ちる形で先にある
- [ ] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->
