---
id: DTAK-30
title: 付与が保存の前に取り消され、一覧に BOUND で載るが秘密を持たない本人を管理者に付け直す手順（DTAK-22 から持ち越し）
status: Done
assignee: []
created_date: '2026-12-04 14:55'
updated_date: '2026-12-05 06:29'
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
- [x] #1 付け直す手順（一覧から外して付け直す・別の手段など）を決め、docs/04 §4.5 に書いてある
- [x] #2 決めた動きを確かめる試験が、機能の欠如で落ちる形で先にある
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05 利用者の決定: 新しい仕組みは作らず、ほかの管理者が既存の「管理者を外す」でその BOUND の項目を外してから、もう一度「管理者にする」を押す手順にする。画面でその手順を案内する（付与を取り消したときの文 DTAK-31 と、管理者の一覧で秘密を持たない BOUND の本人が見える所）。

2026-12-05 PR #71 で main に入った。本人の固定文に「ほかの管理者に、管理者から外してから管理者にするを押し直してもらってください」を足した。外す→呼び名を付ける→管理者にするの手順で本人が管理者になることを試験で確かめた（本体は変えていない）。管理者の側では秘密を持たない BOUND を見分けられないので案内は出さない。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
付与が保存の前に取り消された本人に、外してから付け直す手順を案内するようにした（PR #71）。
<!-- SECTION:FINAL_SUMMARY:END -->
