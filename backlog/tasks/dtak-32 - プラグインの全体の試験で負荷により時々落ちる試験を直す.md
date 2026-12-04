---
id: DTAK-32
title: プラグインの全体の試験で負荷により時々落ちる試験を直す
status: In Progress
assignee: []
created_date: '2026-12-04 14:55'
updated_date: '2026-12-04 14:55'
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
- [ ] #1 LanProofRenewalTest の落ちる原因を確かめ、負荷をかけた繰り返しで落ちなくなっている
- [ ] #2 InitialManagementTest・NewGroupAfterEraseTest・AdministrationButtonsTest について、負荷をかけた繰り返しで落ちるかを確かめ、落ちるものは原因を直している
- [ ] #3 製品の欠陥が見つかったら直さずに報告し、別のタスクにしている
<!-- AC:END -->
