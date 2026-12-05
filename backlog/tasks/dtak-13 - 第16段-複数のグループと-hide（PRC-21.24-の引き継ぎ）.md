---
id: DTAK-13
title: '第16段: 複数のグループと hide（PRC-21.24 の引き継ぎ）'
status: In Progress
assignee: []
created_date: '2026-11-16 00:24'
updated_date: '2026-12-05 04:36'
labels:
  - stage-16
dependencies:
  - DTAK-9
references:
  - 'PRC-163:backlog/tasks/prc-21.24'
  - 'PRC-163:docs/decisions/0030-device-as-lan-router.md'
priority: medium
ordinal: 13000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ADR 0030 答え 167 の第16段。1 台の EUD が複数のグループに同時に入れるようにする（DT-FN-35・答え 164・165）。異なるグループの間では自分のデータ（自分の位置と自分の ATAK で作った物）だけを送り、あるグループから受けたほかの人の物を別のグループへ送らない。送る物はグループごとに選び、鍵・保存・セッションはグループごとにすべて分ける（答え 165）。hide の印の物を外へ出さない扱い（DT-FN-04・02 の 6.2）もこの段で作る。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 核とプラグインで、グループ A から受けた他人の物がグループ B へ送られないことを PC の試験で確かめている
- [x] #2 グループごとに鍵・保存・セッションが分かれ、片方を消去してももう片方が残ることを PC の試験で確かめている
- [ ] #3 核・プラグインの試験と lint が通る（核 core/build.sh clean test、プラグイン cd plugin && ./build.sh assembleCivDebug testCivDebugUnitTest lintCivDebug -x takdevLint、plugin/lint-core.sh で NewApi 0 件、git diff --check）
- [ ] #4 細目は作業者の案と二者の討論のレビューで決め、PRC-163:docs/decisions/0030-device-as-lan-router.md と docs/04-detailed-design.md に書いてある。レビューで必修の指摘が残っていない
- [ ] #5 S20 と Xperia 1 で 2 つのグループを作り、グループごとに送る物を選べることを確かめている
- [ ] #6 logcat に CoT の中身・鍵・招待・TOTP・PSK が出ていない
- [x] #7 hide の印の物が、グループの外とほかのグループへ DistribuTAK から送られないこと（同じグループの中へは送る）を PC の試験で確かめている
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04 利用者の決定: 同時に動かすグループは 2 つ、hide の物も同じグループの中へは送る（AC の hide の項目をこの意味に直した）、今の保存は 1 つ目のグループとしてそのまま使い版 6 の形式を変えない、位置の uid・コールサインは全グループで同じ（制約）、まず位置だけで作る（作った物は DTAK-15 のあと）、版の時刻の最大値はグループごと。最初の PR（保存の層と docs/04 §8.4）は PR #39 で main に入った（プラグイン 825 件・失敗 0・lint 0・NewApi 0、Fable 5.2 の一者のレビューで必修なし）。次は LanController をグループごとに分ける。要確認は docs/04 §9 の 35〜38。

2026-12-05 PR #57（保存の口を枠に結ぶ）・#60（LanGroups・2 つ目の消去・目録の不整合・ポートを避ける）・#61・#62（CoT のハブと柵）で main に入った。AC#1（A から受けた物が B へ送られない）・AC#2（2 つ目を消しても 1 つ目の保存・鍵・セッションが残る）・AC#7（hide の受けた物は同じグループの中だけ。位置の範囲）を PC の試験で確かめた。利用者の決定（12-05）: §9 の 36（消去と同時に柵から外す。切断・失敗でも外す）・38（目録の不整合は 1 つ目だけ動かし、目録が壊れている・目録に無い枠のときだけ消去を勧め、一時的な失敗は起動し直しを勧める）・39（2 つ目を消したら止めて捨て画面から外す、メモリの上限は均等、ポートはどの場面でも避ける）・40〜42（同じ uid の物はあとから届いた方が地図に出る、柵から外れた物を自分で作った物と見なさない仕組みは DTAK-15）。プラグイン 988 件・失敗 0・lint 0・NewApi 0。レビューは Fable 5.2 の一者。次は段 4（画面・組み込み・メモリの上限）を作業中。残り: AC#4 の ADR 0030（利用者）と二者の討論、AC#5・#6 の実機、§9 の 37（自分で作った hide の物、DTAK-15 のあと）。

2026-12-05 段 4 は PR #65 で main に入った: DistribuTakPlugin が LanGroups を作り 2 つ目の制御を CotHub の 2 つ目の口で作る、切り替えの帯とグループごとの見出しつき画面、グループごとに位置を送るかを選ぶ（枠の position.bin。無いときは送る、壊れていたら送らない。利用者の決定）、メモリの上限はバイトの量だけを均等に分ける（件数と相手ごとの上限は分けない。件数を半分にすると満杯のグループ 1 つに足りないため）、1 つ目の同期の途中で 2 つ目を足すと一時的に 1.5 倍になるのはそのままでよい（利用者の決定）。プラグイン 1017 件・失敗 0・lint 0・NewApi 0。コードは段 1〜4 で揃った。残り: AC#4 の ADR 0030（利用者）と二者の討論、AC#5（2 つのグループを作りグループごとに送る物を選べる）・AC#6 の実機（S20・Xperia 1）、§9 の 37（自分で作った hide の物、DTAK-15 のあと）。
<!-- SECTION:NOTES:END -->
