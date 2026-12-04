---
id: DTAK-11
title: '第14段: 管理者の鍵の控えと戻し・メンバーを探す QR（PRC-21.22 の引き継ぎ）'
status: In Progress
assignee: []
created_date: '2026-11-16 00:24'
updated_date: '2026-12-04 14:55'
labels:
  - stage-14
dependencies:
  - DTAK-9
references:
  - 'PRC-163:backlog/tasks/prc-21.22'
  - 'PRC-163:docs/decisions/0030-device-as-lan-router.md'
priority: medium
ordinal: 11000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ADR 0030 答え 167 の第14段。管理者の鍵の控えを QR コードで出し、カメラで戻す（DT-FN-30・31）。メンバーを見つける QR コードと管理者の鍵の写しの QR コードの形（答え 100・107。答え 92 の扱いは鍵の写しにだけ当てる）。QR の画面はスクリーンショットを撮らせない（第9段と同じ）。
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 核で、QR の 2 つの種類の組み立てと読み取り（確かめる値の合わないものを断る）を PC の試験で確かめている
- [ ] #2 プラグインで、鍵の控えを出して別の EUD で戻し、管理者として振る舞えることを PC の試験で確かめている
- [ ] #3 核・プラグインの試験と lint が通る（核 core/build.sh clean test、プラグイン cd plugin && ./build.sh assembleCivDebug testCivDebugUnitTest lintCivDebug -x takdevLint、plugin/lint-core.sh で NewApi 0 件、git diff --check）
- [ ] #4 細目は作業者の案と二者の討論のレビューで決め、PRC-163:docs/decisions/0030-device-as-lan-router.md と docs/04-detailed-design.md に書いてある。レビューで必修の指摘が残っていない
- [ ] #5 S20 と Xperia 1 の間で、鍵の控えの QR を読んで戻すことと、メンバーを探す QR を読むことを確かめている
- [ ] #6 logcat に CoT の中身・鍵・招待・TOTP・PSK が出ていない（鍵の控えの中身も出ていない）
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04 利用者の決定: 戻し先はすでにメンバーの端末だけ。控え（admin-key）は秘密の鍵 32 バイト＋グループ ID、包まない、出せるのは一覧に BOUND で載る自分の鍵だけ。peer は番地・口・握手の鍵・身元の公開鍵・グループ ID で署名なし。新しい署名の接頭辞は足さない。戻し方は案 (b): 戻した鍵で一覧に 1 回だけ署名し、新しい管理者の鍵を戻し先の身元に BOUND で足し、戻した鍵は外す（今の核の checkChain が BOUND の鍵の持ち主の変更を断るため）。管理 DHT の保存の照合に狭い例外が要る。最初の PR（核の QR の形と docs）は PR #38 で main に入った（核 1,693 件・プラグイン 805 件・失敗 0、Fable 5.2 の一者のレビューで必修なし）。legal Q107 への追記は利用者の確認のあと（PRC-163）。

2026-12-04 PR #44 で核の戻しの手順が main に入った。利用者の選び直し: 案 A（2 段階）。段階 1（N+1）は戻した鍵 A で新しい鍵を戻し先の身元に BOUND で足すだけ（A は残し、秘密はすぐ消す）、段階 2（N+2）は新しい鍵が既存の「管理者を外す」手順で A を外す（案 (b) は A が署名したほかのメンバーの証明書が通らなくなり全員の通信が切れるため捨てた）。管理 DHT の STORE に「足すだけ」の狭い例外（A が受け手の最新の一覧に載るときだけ）。利用者の決定: 段階 2 の前の名簿の待ちは上限つき（仮に 600 秒）で管理者が「段階 2 へ進む」を押す、N+2 のあとすぐ N+3 を出して同じ版の勝ち直しの窓を閉じる。核 1,741 件・プラグイン 829 件・失敗 0、Fable 5.2 の一者のレビュー 3 回。未決: 段階 2 でオフラインのメンバーを待つか、段階 1 から段階 2 までの時間の上限。次はプラグインの画面（控えを出す・カメラで戻す・名簿の待ち・段階 2・N+3・peer の QR）。
<!-- SECTION:NOTES:END -->
