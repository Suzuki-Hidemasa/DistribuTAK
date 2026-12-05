---
id: DTAK-32
title: プラグインの全体の試験で負荷により時々落ちる試験を直す
status: In Progress
assignee: []
created_date: '2026-12-04 14:55'
updated_date: '2026-12-05 04:57'
labels: []
dependencies: []
priority: medium
ordinal: 32000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
2026-12-04、DTAK-16 の模擬が CPU を使っている間などにプラグインの全体の試験を走らせると、毎回ちがう 1〜2 件が落ちた（単独で走らせると通る）。RenewalFirstProgressTest は原因（待つ条件が握手を始める前から成り立ち、新しい握手の途中で次に進む）を直した（PR #42）。LanProofRenewalTest.duplicateDeliveryRetriesFirstWithoutAnotherSaveOrRenewalCount は main でも単独で 5 回中 1 回落ち、調査中。ほかに InitialManagementTest・NewGroupAfterEraseTest・AdministrationButtonsTest が全体の実行で 1 回ずつ落ちた。利用者の決定（2026-12-04）: 新しいタスクにする。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 LanProofRenewalTest の落ちる原因を確かめ、負荷をかけた繰り返しで落ちなくなっている
- [x] #2 InitialManagementTest・NewGroupAfterEraseTest・AdministrationButtonsTest について、負荷をかけた繰り返しで落ちるかを確かめ、落ちるものは原因を直している
- [x] #3 製品の欠陥が見つかったら直さずに報告し、別のタスクにしている
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05: 不安定な試験を直した（どれも試験の側。製品の欠陥ではない）。RenewalFirstProgressTest（PR #42: 待つ条件が握手を始める前から成り立っていた）、LanProofRenewalTest（PR #46: 握手中の一瞬を見る assert）、InitialManagementTest（PR #47: 保存中に設計どおり捨てた通信の再送に、実時間 5 秒の待ちが間に合わない）、AdministrationButtonsTest（PR #48: 試験の壁時計が止まっていて、作り直したセッションの 1 通目の時刻が前以下になり、相手が「時刻が古い」で断り続けた）。どれも負荷をかけた診断で直す前に落ち、直したあと 60〜100 回で 0 回。NewGroupAfterEraseTest は負荷をかけても再現せず変えていない。AC#3 の候補（推測。実機では未確認）: 端末の壁時計が、最後に相手に受け入れられた 1 通目の時刻より前に戻ったままセッションの管理を作り直し、かつ同時開始の勝ち側だと、最長 90 秒つながらない。別タスクにするかは利用者の確認待ち。

2026-12-05 AC#3: 時計が戻ったときに最長 90 秒つながらない製品の候補を、利用者の決定でタスク DTAK-35 にした。
<!-- SECTION:NOTES:END -->
