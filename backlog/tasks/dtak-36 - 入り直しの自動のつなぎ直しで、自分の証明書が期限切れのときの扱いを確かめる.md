---
id: DTAK-36
title: 入り直しの自動のつなぎ直しで、自分の証明書が期限切れのときの扱いを確かめる
status: Done
assignee: []
created_date: '2026-12-05 04:57'
updated_date: '2026-12-05 06:29'
labels:
  - session
dependencies: []
priority: low
ordinal: 36000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-26（PR #43）で、手の「接続」は自分の証明書が期限切れのときの扱いを直したが、入り直しの予定（RejoinStart、LanController.pollRejoinStart）の自動のつなぎ直しの道では確かめていない。利用者の決定（2026-12-05）: タスクにして調べる。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 自動のつなぎ直しの道で、自分の証明書が期限切れのときの動きを試験で確かめている
- [x] #2 足りなければ手の「接続」と同じ扱いに直し、直す前に落ちる試験で確かめている。docs/04 に書いてある
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05 PR #72 で main に入った。メンバーの自動のつなぎ直しで、口が閉じていて自分の証明書が期限切れのとき、手の接続と同じく EXPIRED・入り直しへ進める（前は 3 回失敗して止まり入り直しにならなかった）。管理者は口を開けるときに更新するので変えない。プラグイン 1027 件・失敗 0。未決（利用者に確認）: 自己更新が働かずに入り直しの予定の 90 秒の間に管理者の証明書が切れたとき、開け直したあとに予定を作り直すか（今は消去して入り直す扱いとして docs に書いた。ふつうは 1 時間ごとの自己更新で起きない）。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
メンバーの自動のつなぎ直しで自分の証明書が期限切れなら、手の接続と同じく入り直しへ進めるようにした（PR #72）。
<!-- SECTION:FINAL_SUMMARY:END -->
