---
id: DTAK-36
title: 入り直しの自動のつなぎ直しで、自分の証明書が期限切れのときの扱いを確かめる
status: To Do
assignee: []
created_date: '2026-12-05 04:57'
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
- [ ] #1 自動のつなぎ直しの道で、自分の証明書が期限切れのときの動きを試験で確かめている
- [ ] #2 足りなければ手の「接続」と同じ扱いに直し、直す前に落ちる試験で確かめている。docs/04 に書いてある
- [ ] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->
