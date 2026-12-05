---
id: DTAK-33
title: 偽のメンバーを探す QR で、核の未確認の項目が 90 秒残り本物の相手とつながらない
status: To Do
assignee: []
created_date: '2026-12-05 00:16'
labels:
  - dht
  - security
dependencies: []
priority: low
ordinal: 33000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
DTAK-11 の peer QR（PR #55）のレビューで見つかった残り。実在のメンバー X の身元に偽の番地か握手の鍵を付けた QR を読むと、核（UdpEndpoint・SessionManager）の未確認の項目が ATTEMPT_NANOS の 90 秒まで残り、その間は本物の X と、自分から始めても X から始められてもつながらない（試験で確認）。また未確認の枠 MAX_UNCONFIRMED=8 は DHT の発見と共用で、返事のない QR を 8 回読むと発見の握手も最長 90 秒止まる。プラグインは 30 秒であきらめるが、核の項目を落とす口が無い。害は可用性だけ（信頼・鍵には及ばない）。利用者が毎回 QR を読む必要がある。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 プラグインがあきらめた QR の試みについて、核の未確認の項目を落とす口がある（核の API を足すなら docs/04 に書く）
- [ ] #2 偽の QR を読んだあとも、本物の相手と 30 秒以内につながることを試験で確かめている（直す前に落ちる形）
- [ ] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->
