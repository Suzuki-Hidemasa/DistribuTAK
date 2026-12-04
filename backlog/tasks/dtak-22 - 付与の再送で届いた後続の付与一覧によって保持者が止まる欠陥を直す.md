---
id: DTAK-22
title: 付与の再送で届いた後続の付与一覧によって保持者が止まる欠陥を直す
status: Done
assignee: []
created_date: '2026-11-17 12:40'
updated_date: '2026-12-04 11:16'
labels:
  - bug
dependencies: []
references:
  - DTAK-9
ordinal: 22000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-9 第10回の調査（docs/04 §4.5「既知の限界・持ち越し」）で見つかった潜在欠陥。付与の再送で届いた後続の付与一覧が、前の版を保存したあとに届くと、保留の証明が期限切れなのに送信側の管理情報は一致し、長さ 0 の複製から saveMembership の前に例外が出て保持者が止まる。調査用の試験は GrantRetryInvestigationTest にある。経路は ManagedDhtStore.retry から LanDht.step。利用者の決定（2026-11-17）: 別タスクにする。着手は別の許可を待つ。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 再現する試験が先に落ち、直したあとに通る
- [x] #2 後続の付与一覧が前の版の保存後に届いても、保持者が止まらず通信が続く（または決めた安全な側の扱いになる）
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
- [x] #4 docs/04 §4.5 の既知の限界の記述を直す
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04 PR #36（f77d715）で main に入った。保存の前の失敗は付与の依頼を取り消し、保持役を止めない例外（ManagedDhtStore.PersistenceDeferred）を投げる。期限切れの所持証明は受け入れない。直す前に新しい試験 3 件中 2 件が落ちた（保持役が止まった）。プラグイン 799 件・失敗 0・lint エラー 0・NewApi 0、核 1,675 件。レビューは Fable 5.2 の一者（利用者の「可能な限り速く」の指示）で必修なし。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
付与の再送で届いた後続の一覧で保持役が止まる欠陥を直した（PR #36）。回帰の試験・全試験・lint・CI で確かめた。BOUND のまま秘密を失った本人の付け直しは別タスクに分けた。
<!-- SECTION:FINAL_SUMMARY:END -->
