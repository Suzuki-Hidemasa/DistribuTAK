---
id: DTAK-20
title: 読み込み後に旧形式（版 5）の停止印が壊れたときの表示と既存の通信の口の扱いを決める（DTAK-18 から持ち越し）
status: Done
assignee: []
created_date: '2026-11-17 10:21'
updated_date: '2026-12-04 11:16'
labels:
  - security
dependencies: []
references:
  - DTAK-18
priority: medium
type: task
ordinal: 20000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
旧形式（版 5）の保存を読み込んだあと、実行中に停止印が壊れた（読み込み後の破損）ときの扱いが未決。現状は安全側に動く: 保存は IOException で拒否され、新しい通信の口は開かず、再起動すると起動前の検査が INVALID で止まる。ただし storageBlocked と invalidStopMarker は立たないので、INVALID の固定文が必ず出るとは限らない。決めること: (1) 固定文を出すか。(2) すでに開いている通信の口を閉じるか、そのままか。docs/04 §4.5（335 行・757 行付近）はこの場合を決めていない。DTAK-18 の二者のレビュー（out/reviews/dtak18/）から持ち越し。利用者の決定（2026-11-17）: 未決は持ち越しとして Backlog に入れる。DTAK-18 の PR #21 は main に入っている。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 表示（INVALID の固定文を出すか）と、既存の通信の口を閉じるかどうかを、利用者が決めて docs/04 §4.5 に書いてある
- [x] #2 決めた動きを確かめる試験が、機能の欠如で落ちる形で先にある
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-17 利用者の決定: (1) 読み込み後に旧形式（版 5）の停止印が壊れたら、起動前の検査と同じ INVALID の固定文を必ず出す（storageBlocked と invalidStopMarker を立てる）。(2) すでに開いている通信の口は閉じる。実装前に docs/04 §4.5 へ書き、試験を先に書く（機能の欠如で落ちる形）。実装の依頼と push・PR は別の許可を待つ。

2026-12-04 PR #40 で main に入った。実行中の破損でも、入り直しの仮の保存で気づいた場合でも INVALID の固定文を出し、口を閉じる。試験の補助が版 6 を通らず印の検査が走っていなかったのも直した。実装を外すと 6 件が落ちることを確かめた。プラグイン 809 件・失敗 0・lint エラー 0・NewApi 0。復旧中（限定の口）の場合は利用者の決定で別タスク。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
読み込み後に版 5 の停止印が壊れたら INVALID の固定文を出し、通信の口を閉じるようにした（PR #40）。先に落ちる試験・全試験・CI で確かめた。
<!-- SECTION:FINAL_SUMMARY:END -->
