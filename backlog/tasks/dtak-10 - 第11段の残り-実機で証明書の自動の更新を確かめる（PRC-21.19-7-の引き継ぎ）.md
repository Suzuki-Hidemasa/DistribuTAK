---
id: DTAK-10
title: '第11段の残り: 実機で証明書の自動の更新を確かめる（PRC-21.19 #7 の引き継ぎ）'
status: Done
assignee: []
created_date: '2026-11-16 00:24'
updated_date: '2026-12-04 08:31'
labels:
  - stage-11
  - device
dependencies: []
references:
  - 'PRC-163:backlog/tasks/prc-21.19'
  - docs/04-detailed-design.md
priority: medium
ordinal: 10000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
PRC-163 のタスク PRC-21.19（第11段）の残りの受入の条件 #7。第9段の試験のグループの証明書は 2026-11-13 に作り直したもので、残り 1/3 になる 2026-12-03 ごろより後に、S20 と Xperia 1 で自動の更新を確かめる。期限を短くする・閾値を下げる仕組みは作らない（ADR 0030 答え 178 (4)）。それまで 2 台で消去もグループの作り直しもしない。実機に触れるのは利用者かオーケストレーターだけ。未決として、管理者が長く止まり、メンバーの持つ管理者の証明書が切れた場合（04 の 4.4 の末尾）の扱いもここに引き継ぐ。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 S20 と Xperia 1 で、残り 1/3 になったあとに証明書が自動で更新され、残りの日数と更新の回数の表示が変わることを確かめている（2026-12-03 ごろ以降）
- [x] #2 管理者の証明書が切れた場合の扱い（04 の 4.4 の末尾の未決）を二者のレビューで決め、PRC-163:docs/decisions/0030-device-as-lan-router.md と docs/04-detailed-design.md に書いてある
- [x] #3 logcat に CoT の中身・鍵・招待・TOTP・PSK が出ていない（起動し直す前から logcat をファイルに流して取る）
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
【AC#2 の決定（2026-11-17）】二者のレビュー（Astra・Fable 5.2。out/reviews/dtak10-ac2/conclusion.md）の合意を受け、利用者が案 A を採ると決めた。文と試験は DTAK-25 で行う。管理者もメンバーも証明書が切れた場合の復旧は DTAK-26 に分けた（利用者が別タスクにすると決めた）。AC#2 は、DTAK-25 が終わり、ADR 0030 への追記（PRC-163 側。利用者が書く）が済んだら印を付ける。

【AC#2 完了（2026-11-18）】docs/04 §4.4 は DTAK-25（PR #25、a39bd2e）で main に入った。ADR 0030 の答え 215 は PRC-163 に追記した（コミット 817f231。push は利用者）。AC#1・#3 は 2026-12-03 ごろ以降の実機の確認として残る。

【AC#1・#3 完了（2026-12-04）】AC#1: 利用者が S20 と Xperia 1 の両方で、証明書が自動で更新され、残りの日数と更新の回数の表示が変わったことを確かめた。
AC#3: 更新の時刻のログは 2 台とも端末のバッファに残っていなかった（残りは 12-04 の分だけ）。そこで、2 台で logcat（-b all）を流し始めてから ATAK を止めて起動し直し、約 4 分記録した（記録は out/device-check/dtak10/ に置き、git には入れない）。ATAK のプロセスの行を調べ、招待の URL（distributak://）・otpauth・秘密鍵の PEM・CoT の要素（event・point）・PSK の値は 2 台とも 0 件。DistribuTAK のタグの行（各 21 件）は固定の文字列だけ（読み込みの確認・自己診断の PASS・LAN_RESTORED・LAN_ESTABLISHED）。長い base64・16 進の文字列は ATAK 本体と Android のタグ（ファイルのパス・製品の一覧のハッシュ）の行だけで、プラグインの行には無かった。
補足: 2 台のプラグインは 2026-11-15 に入れた版のまま（DTAK-9 第7〜10回・DTAK-18・19・25 より前）。取れたのは起動と LAN の確立の区間で、受信の行は無く、この区間に CoT が流れたかは確かめていない。実際の通信の中での確認は、新しい版を入れたあとの DTAK-9 AC#6 で取り直す。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
実機（S20・Xperia 1）で証明書の自動の更新を確かめた（AC#1、利用者の確認）。管理者の証明書が切れた場合の扱いは DTAK-25 と ADR 0030 の答え 215 で決めた（AC#2）。ATAK の起動し直しの前から取った logcat に、CoT の中身・鍵・招待・TOTP・PSK が出ていないことを、種類ごとの件数で確かめた（AC#3）。両方の証明書が切れた場合の復旧は DTAK-26 に残る。
<!-- SECTION:FINAL_SUMMARY:END -->
