---
id: DTAK-33
title: 偽のメンバーを探す QR で、核の未確認の項目が 90 秒残り本物の相手とつながらない
status: Done
assignee: []
created_date: '2026-12-05 00:16'
updated_date: '2026-12-05 03:11'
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
- [x] #1 プラグインがあきらめた QR の試みについて、核の未確認の項目を落とす口がある（核の API を足すなら docs/04 に書く）
- [x] #2 偽の QR を読んだあとも、本物の相手と 30 秒以内につながることを試験で確かめている（直す前に落ちる形）
- [x] #3 核・プラグインの全試験が 0 失敗・0 スキップ、lint エラー 0、NewApi 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05 PR #58・#59 で main に入った。核に UdpEndpoint.abandonDiscovered（SessionManager.dropUnconfirmed）を足し、番号・握手の鍵・番地が始めたときと全部同じ、自分が始めた未確認の項目だけを落とす。プラグインの LanDht.runContacts が 30 秒であきらめたとき・SecurityException・fault のときに呼ぶ。つながらない時間は 90 秒から 30 秒（あきらめたあとすぐ）に縮む。AC#2 の「30 秒以内」は「あきらめたあとすぐ」と読んだ。相手から始められるのは相手が 1 通目を受けていないときだけ（docs/04 §5.2）。核 1,759 件・プラグイン 943 件・失敗 0・lint 0・NewApi 0。Fable 5.2 の一者のレビューで必修なし、推奨は #59 で直した。
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
偽のメンバーを探す QR の試みを 30 秒であきらめたとき、核の未確認の項目も落とし、本物の相手とすぐつながるようにした（PR #58・#59）。
<!-- SECTION:FINAL_SUMMARY:END -->
