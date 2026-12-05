// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminBinding;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.MemberDirectory;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 両方の端末がオンラインの外し（段階 2 と、ふつうの「管理者を外す」）では、保存の相手を捨てない（04 §4.5）。
 * 外す前に出し直した証明書へ、出す側・受ける側の保存の枠が N+2 の保存より前に替わるため（試験の進め方での結果。04 §4.5 に、時刻しだいで替わる前に N+2 が届く余地を書いた）。
 * 捨てたあとで保存し直しても見逃さないように、捨てた記録（{@code LAN_SIGNER_REMOVED_PEER}。相手を保存し直す処理より先に出す）と画面の文も見る。
 * また、捨てた相手と同じ身元が有効な新しい証明書で残るときは、自動で保存の相手に登録し直す（2026-12-05 の利用者の決定 B）。
 * 出し直しの証明書（更新待ちか名簿）があれば、捨てずにそれへ差し替える（2026-12-05 の利用者の決定）。オンラインの出し直しは名簿に入るので、出す側の競合は名簿からの差し替えで閉じる。
 * <p>
 * When both devices are online during a removal (stage 2 and the ordinary "remove administrator"), the saved peer is not dropped (04 §4.5),
 * because both the issuing and the receiving side's saved slot switches to the reissued certificate before the N+2 save (as observed with this test's pacing; 04 §4.5 records that, depending on timing, N+2 may arrive before the switch).
 * So that a re-save after a drop is not missed, the drop log ({@code LAN_SIGNER_REMOVED_PEER}, emitted before the peer is saved again) and the screen text are checked too.
 * When the same identity as the dropped peer remains with a valid new certificate, it is registered again as the saved peer automatically (the user's decision B of 2026-12-05).
 * When there is a reissued certificate (pending renewal or roster), the peer is replaced with it instead of being dropped (the user's decision of 2026-12-05). The online reissue goes to the roster, so the issuing side's race is closed by the replacement from the roster.
 */
public class OnlineSignerRemovalTest {
    static final String DROPPED="LAN_SIGNER_REMOVED_PEER";
    static LanGroup group(LanControllerHarness h)throws Exception{return UnknownOnlineTest.group(h);}
    // 捨てていないことを、記録・画面の文・保存の枠の署名者で確かめる。
    // Checks via the log, the screen text and the signer of the saved slot that nothing was dropped.
    static void keptPeer(LanControllerHarness h,byte[] removedKey)throws Exception{
        assertEquals(0,AdminRemovalWindowTest.logs(h,DROPPED));
        for(String text:h.ui.statusTexts){assertFalse(text,text.contains(LanController.SIGNER_REMOVED_PEER));}
        var g=group(h);
        assertNotNull(g.peerCertificate);assertFalse(g.signerRemovedPeerForgotten);
        assertFalse(Crypto.equal(g.peerCertificate.signer(),removedKey));
        try(var saved=h.disk.load(LanControllerHarness.CLOCK)){
            assertNotNull(saved.peerCertificate);assertFalse(Crypto.equal(saved.peerCertificate.signer(),removedKey));
        }
    }
    // 保存の相手の更新待ちの有無と、名簿に同じ身元の、外す鍵でない署名の証明書があるか。
    // Whether the saved peer has a pending renewal, and whether the roster holds a certificate of the same identity not signed by the removed key.
    static String pendingAndRoster(LanGroup g,byte[] removed){
        boolean roster=false;
        if(g.management!=null){for(byte[] encoded:g.management.roster){var r=AdminRecords.decode(encoded);
            if(r.kind()==AdminRecords.Kind.CERTIFICATE&&Crypto.equal(r.field(0),g.peerCertificate.field(0))&&!Crypto.equal(r.signer(),removed)){roster=true;}}}
        return "pending="+(g.pendingRenewal(Crypto.blake2s(g.peerCertificate.field(0)))!=null)+" roster="+roster;
    }
    @Test public void onlineStageTwoKeepsBothSavedPeers()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            // N+2 の保存のとき、どちらの端末も保存の相手の更新待ちを持たず、名簿に出し直した証明書があることを記録する（04 §4.5。この競合は名簿からの差し替えで閉じる）。
            // Records that at the N+2 save neither device holds a pending renewal for its saved peer and the roster holds the reissued certificate (04 §4.5; this race is closed by the replacement from the roster).
            var seen=new java.util.ArrayList<String>();
            for(var h:java.util.List.of(p.m,p.a)){
                var armed=new java.util.concurrent.atomic.AtomicBoolean(true);
                h.disk.beforeCandidateSave=()->{
                    try{if(armed.getAndSet(false)){seen.add(pendingAndRoster(group(h),restored));}}catch(Exception e){throw new IllegalStateException(e);}
                };
            }
            AdminRemovalWindowTest.confirmStageTwo(p);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.a)==n+3,p.a,p.m);
            AdminRemovalWindowTest.ticks(10,p.a,p.m);
            p.m.disk.beforeCandidateSave=null;p.a.disk.beforeCandidateSave=null;
            assertEquals(java.util.List.of("pending=false roster=true","pending=false roster=true"),seen);
            keptPeer(p.m,restored);keptPeer(p.a,restored);
            assertTrue(p.a.endpoint().isEstablished(group(p.m).id())&&p.m.endpoint().isEstablished(group(p.a).id()));
        }
    }
    /**
     * ふつうの「管理者を外す」: 加入させた管理者（A）を、あとから管理者になった M が外す。両方の保存の相手の証明書は A の署名から始まる。
     * <p>
     * Ordinary "remove administrator": M, which became an administrator later, removes A, which admitted it. Both saved peer certificates start signed by A.
     */
    @Test public void onlineOrdinaryRemovalKeepsBothSavedPeers()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            ManagementReviewFixTest.promoted(p);
            byte[] removed=Crypto.ed25519Public(group(p.a).administratorSecret);
            assertTrue(Crypto.equal(group(p.a).peerCertificate.signer(),removed));
            assertTrue(Crypto.equal(group(p.m).peerCertificate.signer(),removed));
            long n=AdminRemovalWindowTest.version(p.m);
            // M の側で A に呼び名を付ける（選ぶ画面は呼び名のある相手だけを出す）。
            // Give A a label on M's side (the choice screen lists only labelled peers).
            var m=group(p.m);var directory=new MemberDirectory(m.state);directory.restoreSnapshot(m.management.roster);directory.saved(m.peerCertificate);
            var labels=new java.util.TreeMap<>(m.management.aliases);
            labels.put(java.util.Base64.getEncoder().encodeToString(m.peerCertificate.field(0)),NamingScreenTest.label());
            p.m.disk.saveDirectory(m,directory,labels);
            p.wall.now.addAndGet(3);
            p.m.ui.confirmation=null;p.m.ui.choices=null;
            p.m.controller.chooseManagement(p.m.controller.ticket(),LanController.ManagementAction.REMOVE);p.m.drain();
            assertNotNull(p.m.ui.choices);assertEquals(1,p.m.ui.choices.size());
            p.m.controller.selectManagement(p.m.ui.choiceToken,p.m.ui.choices.get(0).token);p.m.drain();
            assertNotNull(p.m.ui.confirmation);
            p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.m)==n+2,p.a,p.m);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.a)==n+2,p.a,p.m);
            AdminRemovalWindowTest.ticks(10,p.a,p.m);
            assertFalse(group(p.a).isAdministrator());
            keptPeer(p.m,removed);keptPeer(p.a,removed);
        }
    }
    /**
     * オンラインの段階 2 で、M が N+2 を保存する直前に、M の保存の枠を出し直す前の A の証明書（戻した鍵の署名）に戻す。
     * 枠を切り替える処理と N+2 の確定の間に相手の FIRST が届いた形（04 §4.5）と同じく、保存の道（{@code VersionSixStorage.prepare}）が相手を捨てる。
     * 捨てた保存が終わったら、M の定期の処理を止めて返す（相手を保存し直す前）。
     * <p>
     * During an online stage 2, just before M saves N+2, puts A's certificate from before the reissue (signed by the restored key) back into M's saved slot.
     * As when the peer's FIRST arrives between the slot switch and the N+2 commit (04 §4.5), the save path ({@code VersionSixStorage.prepare}) drops the peer.
     * Once the dropping save has finished, it returns with M's periodic processing stopped (before the peer is saved again).
     */
    static AdminRecords.Record dropDuringOnlineStageTwo(UnknownOnlineTest.Pair p)throws Exception{return dropDuringOnlineStageTwo(p,p.m,false);}
    /**
     * node の側で捨てる形を作る。everySave なら、捨てるまで node の保存の候補のたびに枠を戻す（受ける側では、N+2 の前にほかの保存が入りうるため）。
     * <p>
     * Makes the dropping shape on node's side. With everySave, the slot is put back before every candidate save of node until the drop (on the receiving side other saves may come before N+2).
     */
    static AdminRecords.Record dropDuringOnlineStageTwo(UnknownOnlineTest.Pair p,LanControllerHarness node,boolean everySave)throws Exception{
        AdminRemovalWindowTest.restored(p);
        var old=group(node).peerCertificate;
        var armed=new java.util.concurrent.atomic.AtomicBoolean(true);var dropped=new java.util.concurrent.atomic.AtomicBoolean();
        // 名簿の出し直した証明書は差し替え先になるので（04 §4.5）、捨てる形を作るため、名簿の同じ身元の項目も出し直す前の証明書に戻す。
        // The reissued certificate in the roster is a replacement (04 §4.5), so to make the dropping shape the roster entry of the same identity is put back to the certificate from before the reissue too.
        node.disk.beforeCandidateSave=()->{
            try{
                if((everySave&&!dropped.get())||armed.getAndSet(false)){var g=group(node);g.peerCertificate=old;if(g.management!=null){rosterWith(g,old);}}
            }catch(Exception e){throw new IllegalStateException(e);}
        };
        node.disk.afterCandidateSave=snapshot->{
            try{if(group(node).signerRemovedPeerForgotten){dropped.set(true);}}catch(Exception e){throw new IllegalStateException(e);}
        };
        AdminRemovalWindowTest.confirmStageTwo(p);
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(8);
        while(!dropped.get()){
            assertTrue("drop timed out",System.nanoTime()<end);
            for(var each:java.util.List.of(p.a,p.m)){each.offset.addAndGet(100_000_000L);each.tick();if(dropped.get()){break;}}
            Thread.sleep(5);
        }
        node.disk.beforeCandidateSave=null;node.disk.afterCandidateSave=null;
        // 受ける側では、捨てた受け取りと同じ定期の処理の中で登録し直すことがあるので、捨てたことは保存のときの印（dropped）だけで確かめる。
        // On the receiving side the peer may be registered again within the same periodic processing as the dropping receipt, so the drop is checked only by the mark at save time (dropped).
        if(!everySave){
            var g=group(node);
            assertNull(g.peerCertificate);assertTrue(g.signerRemovedPeerForgotten);
            try(var saved=node.disk.load(p.wall)){assertNull(saved.peerCertificate);}
        }
        return old;
    }
    // メモリの名簿で、certificate と同じ身元の項目を certificate に置き換える（試験で作る形）。
    // Replaces the entry of the same identity as certificate in the in-memory roster with certificate (a shape made by the test).
    static void rosterWith(LanGroup g,AdminRecords.Record certificate){
        var old=g.management;var roster=new java.util.ArrayList<byte[]>();
        for(byte[] encoded:old.roster){roster.add(Crypto.equal(AdminRecords.decode(encoded).field(0),certificate.field(0))?certificate.encode():encoded);}
        g.management=new ManagementState(old.generation,old.snapshot,old.union,roster,old.legacyPermissions,old.aliases,old.reservations,old.outgoing,
                old.legacyAdministratorBasis,old.stopReason,old.checkpoint);
    }
    /**
     * オンラインの段階 2 の競合（04 §4.5）: M が N+2 を保存するとき、保存の枠はまだ出し直す前の A の証明書（戻した鍵の署名）で、出し直した証明書は名簿にだけある。
     * 名簿の証明書は候補の一覧の管理者の署名で検査を通るので、捨てずにそれへ差し替えて保存し、口の期待も替え、セッションも続く（2026-12-05 の利用者の決定）。
     * <p>
     * The online stage-2 race (04 §4.5): when M saves N+2, its saved slot still holds A's certificate from before the reissue (signed by the restored key) and the reissued certificate is only in the roster.
     * The roster certificate passes the check under an administrator of the candidate list, so the peer is replaced with it instead of being dropped, the endpoint's expectation is updated, and the session continues (the user's decision of 2026-12-05).
     */
    @Test public void onlineStageTwoRaceReplacesThePeerWithTheRosterCertificate()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            var old=group(p.m).peerCertificate;assertTrue(Crypto.equal(old.signer(),restored));
            var armed=new java.util.concurrent.atomic.AtomicBoolean(true);
            var reissued=new java.util.concurrent.atomic.AtomicReference<AdminRecords.Record>();var seen=new java.util.concurrent.atomic.AtomicReference<String>();
            // 最初の保存の候補（N+2）の直前に、保存の枠だけを出し直す前の証明書へ戻す（名簿はそのまま）。
            // Just before the first candidate save (N+2), only the saved slot is put back to the certificate from before the reissue (the roster stays).
            p.m.disk.beforeCandidateSave=()->{
                try{
                    if(!armed.getAndSet(false)){return;}
                    var g=group(p.m);reissued.set(g.peerCertificate);g.peerCertificate=old;seen.set(pendingAndRoster(g,restored));
                }catch(Exception e){throw new IllegalStateException(e);}
            };
            AdminRemovalWindowTest.confirmStageTwo(p);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.a)==n+3,p.a,p.m);
            AdminRemovalWindowTest.ticks(10,p.a,p.m);
            p.m.disk.beforeCandidateSave=null;
            assertNotNull("race",reissued.get());assertFalse(Crypto.equal(reissued.get().signer(),restored));
            assertEquals("pending=false roster=true",seen.get());
            keptPeer(p.m,restored);
            assertArrayEquals(reissued.get().encode(),group(p.m).peerCertificate.encode());
            try(var saved=p.m.disk.load(LanControllerHarness.CLOCK)){assertArrayEquals(reissued.get().encode(),saved.peerCertificate.encode());}
            assertEquals(1,AdminRemovalWindowTest.logs(p.m,REPLACED));
            assertTrue(p.a.endpoint().isEstablished(group(p.m).id())&&p.m.endpoint().isEstablished(group(p.a).id()));
        }
    }
    // 同じ身元が、外した鍵でない署名の証明書で保存の枠に戻ったか。
    // Whether the same identity is back in the saved slot with a certificate not signed by the removed key.
    static void registeredAgain(LanControllerHarness h,AdminRecords.Record old,byte[] restored)throws Exception{
        var g=group(h);
        assertNotNull(g.peerCertificate);assertFalse(g.signerRemovedPeerForgotten);
        assertTrue(Crypto.equal(g.peerCertificate.field(0),old.field(0)));assertFalse(Crypto.equal(g.peerCertificate.signer(),restored));
        try(var saved=h.disk.load(LanControllerHarness.CLOCK)){
            assertNotNull(saved.peerCertificate);assertTrue(Crypto.equal(saved.peerCertificate.field(0),old.field(0)));
            assertFalse(Crypto.equal(saved.peerCertificate.signer(),restored));
        }
        assertFalse(h.ui.last.text,h.ui.last.text.contains(LanController.SIGNER_REMOVED_PEER));
    }
    /**
     * 決定 B: 口が生きている間に捨てても、同じ身元が有効な新しい証明書で残っていれば、次の定期の処理で保存の相手に登録し直す。捨てた記録は 1 回出る。
     * <p>
     * Decision B: even if the peer is dropped while the endpoint stays up, when the same identity remains with a valid new certificate the next periodic processing registers it again. The drop is logged once.
     */
    @Test public void droppedPeerWithValidNewCertificateIsRegisteredAgainWhileRunning()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            var old=dropDuringOnlineStageTwo(p);
            LanProofRenewalTest.until(()->group(p.m).peerCertificate!=null,p.a,p.m);
            AdminRemovalWindowTest.ticks(5,p.a,p.m);
            registeredAgain(p.m,old,restored);
            assertEquals(1,AdminRemovalWindowTest.logs(p.m,DROPPED));
            LanProofRenewalTest.until(()->p.m.endpoint().isEstablished(group(p.a).id()),p.a,p.m);
        }
    }
    /**
     * 受ける側の実際の道（04 §4.5）: 元の端末（A）が、枠を替える前に N+2 を受ける。同じ候補で自分の管理者の鍵が外れ、保存の相手（M。戻した鍵の署名）も捨てる。
     * 口が生きている間は、次の定期の処理で決定 B の動きで M を登録し直し、セッションも続く。捨てた記録は 1 回出る。
     * <p>
     * The receiving side's actual path (04 §4.5): the original device (A) receives N+2 before switching its slot. In the same candidate its own administrator key is removed and the saved peer (M, signed by the restored key) is dropped.
     * While the endpoint stays up, the next periodic processing registers M again by decision B and the session continues. The drop is logged once.
     */
    @Test public void receivingSideDropsWithItsOwnRemovalAndRegistersAgainWhileRunning()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            var old=dropDuringOnlineStageTwo(p,p.a,true);
            assertTrue(Crypto.equal(old.signer(),restored));
            assertFalse(group(p.a).isAdministrator());
            LanProofRenewalTest.until(()->group(p.a).peerCertificate!=null,p.a,p.m);
            AdminRemovalWindowTest.ticks(5,p.a,p.m);
            registeredAgain(p.a,old,restored);
            assertFalse(group(p.a).isAdministrator());
            assertEquals(1,AdminRemovalWindowTest.logs(p.a,DROPPED));
            LanProofRenewalTest.until(()->p.a.endpoint().isEstablished(group(p.m).id())&&p.m.endpoint().isEstablished(group(p.a).id()),p.a,p.m);
            // N+2 を受けて管理者でなくなった A も、招待を読むと「所属済みです」で断られ、保存も口も変わらない（04 §4.5）。
            // A, no longer an administrator after receiving N+2, is also refused with "所属済みです" when reading an invitation, and neither the save nor the endpoint changes (04 §4.5).
            var endpoint=p.a.endpoint();byte[] before=p.a.disk.state.value.clone();
            p.a.controller.join(p.a.unreachable(),p.a.controller.ticket());p.a.drain();
            assertTrue(p.a.ui.last.text,p.a.ui.last.text.contains("所属済みです"));
            assertSame(endpoint,p.a.endpoint());assertArrayEquals(before,p.a.disk.state.value);
        }
    }
    /**
     * 決定 B（起動し直したとき。2026-12-05 の利用者の決定で、今の動きのまま。戻った端末が今どうなるかは {@code returningDeviceAfterRestartIsRefusedButJoinsAgainAfterErase}）: 捨てたあと、保存し直す前に ATAK を起動し直すと、口の期待と核の表が消え、保存の枠も空なので、
     * 起動し直した側からは接続を始めない。相手が接続し直すと、相手の証明書が有効なら保存しない一時的な相手としてはつながるが（2026-12-05 の利用者の決定）、保存の相手は戻らない。捨てた印は保存しないので、捨てた文も出ない。
     * <p>
     * Decision B (after a restart; by the user's decision of 2026-12-05 the current behaviour stays; what happens to the returning device now is in {@code returningDeviceAfterRestartIsRefusedButJoinsAgainAfterErase}): if ATAK restarts after the drop and before the peer is saved again, the endpoint's expectation and the core table are gone
     * and the saved slot is empty, so the restarted side does not start a connection. When the peer reconnects with a valid certificate it may connect as a volatile peer (user's decision of 2026-12-05), but the saved peer does not come back.
     * The dropped mark is not saved, so the drop text is not shown either.
     */
    @Test public void droppedPeerDoesNotComeBackAfterRestart()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            dropDuringOnlineStageTwo(p);
            p.m.controller.close();p.m.drain();
            try(var again=new LanControllerHarness(p.m.disk,CotPort.NONE,p.wall)){
                for(int i=0;i<20;i++){p.a.offset.addAndGet(10_000_000_000L);again.offset.addAndGet(10_000_000_000L);AdminRemovalWindowTest.ticks(3,p.a,again);}
                assertNull(group(again).peerCertificate);assertFalse(again.ui.last.text.contains(LanController.SIGNER_REMOVED_PEER));
                assertTrue(again.ui.last.text.contains("相手: 未登録"));
                // 相手（A）が通信を止めて始め直すと、一時的な相手としてはつながりうるが、保存の相手の枠には戻らない。
                // When the peer (A) stops and restarts its network it may connect as a volatile peer, but it does not return to the saved slot.
                p.a.controller.disconnect();p.a.drain();p.a.controller.connect();p.a.drain();
                for(int i=0;i<20;i++){p.a.offset.addAndGet(1_000_000_000L);again.offset.addAndGet(1_000_000_000L);AdminRemovalWindowTest.ticks(3,p.a,again);}
                assertNull(group(again).peerCertificate);assertTrue(again.endpoint().knownPeers().isEmpty());
            }
        }
    }
    /**
     * 起動し直したあとの戻った端末（A。自分の証明書は有効）の今の動き（04 §4.5・§8.1 (c)）。ここでの A は N+2 を受けていない元の端末で、手元ではまだ管理者。
     * 外したあとの管理者（M。戻しで新しい鍵を持つ管理者で、グループを作った端末ではない）は、保存の枠が空でも、ふつうの招待も入り直しの招待も作れる。
     * A は保存済みのメンバーで、証明書の期限切れも新しい鍵の印も立たないので、M の本物の招待（どちらの形も）を読んでも、中身を見る前に「所属済みです」で断られ、保存も口も変わらない（同じ身元では戻れない）。
     * A は「消去」してから M の新しい招待で、新しい身元で加入し直せる（作った端末でない管理者の招待での加入も、これで確かめる）。
     * <p>
     * Current behaviour of the returning device (A, whose own certificate is valid) after a restart (04 §4.5, §8.1 (c)). Here A is the original device that has not received N+2 and is still an administrator locally.
     * The administrator after the removal (M, which holds a new key from the restore and is not the device that created the group) can make both an ordinary and a rejoin invitation even with an empty saved slot.
     * A is a saved member and neither the certificate-expired nor the newer-key mark is set, so reading M's real invitation (either form) is refused with "所属済みです" before its contents are looked at, and neither the save nor the endpoint changes (it cannot come back with the same identity).
     * After "erase", A can join again with a new identity through a new invitation from M (this also checks joining with an invitation from an administrator that is not the device that created the group).
     */
    @Test public void returningDeviceAfterRestartIsRefusedButJoinsAgainAfterErase()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            dropDuringOnlineStageTwo(p);
            p.m.controller.close();p.m.drain();
            try(var again=new LanControllerHarness(p.m.disk,CotPort.NONE,p.wall)){
                AdminRemovalWindowTest.ticks(5,p.a,again);
                assertNull(group(again).peerCertificate);assertTrue(group(p.a).isAdministrator());
                returningDevice(again,p.a);
            }
        }
    }
    /**
     * 上と同じ場面で、戻った端末（A）が N+2 以降を受けて管理者でなくなっている形。M の起動し直しのあとでは A と M の握手が通らないので、
     * M の一覧の N+2 以降を A の状態へ試験で入れて保存し、A を起動し直す（試験で作る形）。動きは上と同じ。
     * <p>
     * The same scene where the returning device (A) has received N+2 and later and is no longer an administrator. After M's restart the handshake between A and M does not complete,
     * so the test puts M's lists from N+2 on into A's state, saves it and restarts A (a shape made by the test). The behaviour is the same as above.
     */
    @Test public void returningNonAdministratorAfterRestartIsRefusedButJoinsAgainAfterErase()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            dropDuringOnlineStageTwo(p);
            p.m.controller.close();p.m.drain();
            try(var again=new LanControllerHarness(p.m.disk,CotPort.NONE,p.wall)){
                AdminRemovalWindowTest.ticks(5,p.a,again);
                var a=group(p.a);long from=a.state.administrators().version();
                var lists=new java.util.TreeMap<Long,AdminRecords.Record>();
                for(byte[] encoded:group(again).state.snapshot().records()){
                    var r=AdminRecords.decode(encoded);
                    if(r.kind()==AdminRecords.Kind.ADMINS&&r.version()>from){lists.put(r.version(),r);}
                }
                assertTrue(lists.containsKey(from+1));
                for(var r:lists.values()){assertTrue(a.state.acceptAdministrators(r,missing->{}));}
                // 保存の道（VersionSixStorage.install）と同じく、外れた管理者の鍵を消す。
                // As the save path does (VersionSixStorage.install), wipe the removed administrator key.
                assertFalse(a.state.administrators().hasEntry(Crypto.ed25519Public(a.administratorSecret)));
                Crypto.wipe(a.administratorSecret);a.administratorSecret=new byte[0];
                p.a.disk.save(a);
                p.a.controller.close();p.a.drain();
                try(var back=new LanControllerHarness(p.a.disk,CotPort.NONE,p.wall)){
                    AdminRemovalWindowTest.ticks(5,back,again);
                    assertFalse(group(back).isAdministrator());
                    assertEquals(AdminRemovalWindowTest.version(again),AdminRemovalWindowTest.version(back));
                    returningDevice(again,back);
                }
            }
        }
    }
    /**
     * 管理者（admin。作った端末でない管理者）の本物の招待で、戻った端末（back）が断られ、消去したあとの back が新しい身元で加入できることを確かめる。
     * <p>
     * Checks that the returning device (back) is refused with a real invitation of the administrator (admin, not the device that created the group), and that back can join with a new identity after erase.
     */
    static void returningDevice(LanControllerHarness admin,LanControllerHarness back)throws Exception{
        assertTrue(admin.ui.last.text,group(admin).isAdministrator());
        assertFalse(back.ui.last.rejoin);
        var endpoint=back.endpoint();byte[] before=back.disk.state.value.clone();byte[] oldIdentity=group(back).certificate.field(0).clone();
        for(boolean rejoin:new boolean[]{false,true}){
            var value=rejoin?admin.rejoinInvitation():admin.invitation();
            assertFalse(admin.ui.last.text,admin.ui.last.text.contains("招待を止めました"));
            back.controller.join(value,back.controller.ticket());back.drain();
            assertTrue(back.ui.last.text,back.ui.last.text.contains("所属済みです"));
            assertSame(endpoint,back.endpoint());assertArrayEquals(before,back.disk.state.value);
        }
        // 戻った端末は、消去してから新しい招待で、新しい身元で加入し直せる。
        // The returning device can join again with a new identity through a new invitation after erase.
        back.controller.erase();back.drain();assertTrue(back.disk.erased);
        // 製品の消去は停止の印（stop-marker.bin）と管理ファイルも消す（StoreFiles.deleteRecords）。試験の Disk の消去はこれらを残すので、空で作り直す。
        // The product's erase also deletes the stop marker (stop-marker.bin) and the management files (StoreFiles.deleteRecords). The test Disk's erase keeps them, so they are recreated empty.
        back.disk.enableSix();
        long issued=AdminRemovalWindowTest.logs(admin,"LAN_MEMBER_ISSUED");
        back.beginJoin(admin);
        LanControllerHarness.until(()->back.ui.last.member&&AdminRemovalWindowTest.logs(admin,"LAN_MEMBER_ISSUED")>issued,admin,back);
        assertArrayEquals(group(admin).groupId,group(back).groupId);
        assertFalse(Crypto.equal(oldIdentity,group(back).certificate.field(0)));
    }
    static final String REPLACED="LAN_SIGNER_REMOVED_PEER_REPLACED";
    /**
     * 更新待ちへの差し替え（04 §4.5。2026-12-05 の利用者の決定）を、口まで通して確かめる。
     * オンラインの段階 2 の出し直しは、出した証明書を名簿（管理ファイル）に保存し、更新待ち（{@code pendingRenewals}）には入れない（{@code onlineStageTwoKeepsBothSavedPeers} で確かめた）。
     * そこで、M が N+2 を保存する直前に、M の保存の枠を出し直す前の A の証明書（戻した鍵の署名）に戻し、出し直した証明書を更新待ちとして入れる（試験で作る形）。
     * 更新待ちは候補の一覧の管理者の署名で検査を通るので、捨てずにそれに差し替えて保存し、次の定期の処理で口の期待も替え、セッションも続く。
     * <p>
     * Checks the replacement with the pending renewal (04 §4.5, the user's decision of 2026-12-05) through to the endpoint.
     * The online stage-2 reissue saves the issued certificate in the roster (the management file) and does not put it in the pending renewals ({@code pendingRenewals}) (checked by {@code onlineStageTwoKeepsBothSavedPeers}).
     * So, just before M saves N+2, M's saved slot is put back to A's certificate from before the reissue (signed by the restored key) and the reissued certificate is put in as a pending renewal (a shape made by the test).
     * The pending renewal passes the check under an administrator of the candidate list, so the peer is replaced with it instead of being dropped, the next periodic processing updates the endpoint's expectation, and the session continues.
     */
    @Test public void injectedPendingRenewalReplacesThePeerInsteadOfDroppingIt()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            var old=group(p.m).peerCertificate;assertTrue(Crypto.equal(old.signer(),restored));
            byte[] id=Crypto.blake2s(old.field(0));
            var armed=new java.util.concurrent.atomic.AtomicBoolean(true);
            var reissued=new java.util.concurrent.atomic.AtomicReference<AdminRecords.Record>();
            // 最初の保存の候補（N+2）の直前に、枠を出し直す前の証明書へ戻し、出し直した証明書を更新待ちに入れる。
            // Just before the first candidate save (N+2), puts the slot back to the certificate from before the reissue and puts the reissued certificate in the pending renewals.
            p.m.disk.beforeCandidateSave=()->{
                try{
                    if(!armed.getAndSet(false)){return;}
                    var g=group(p.m);var current=g.peerCertificate;
                    assertNull(g.pendingRenewal(id));assertFalse(Crypto.equal(current.signer(),restored));
                    reissued.set(current);g.peerCertificate=old;g.restoreRenewal(id,current.encode());
                }catch(Exception e){throw new IllegalStateException(e);}
            };
            AdminRemovalWindowTest.confirmStageTwo(p);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.a)==n+3,p.a,p.m);
            AdminRemovalWindowTest.ticks(10,p.a,p.m);
            p.m.disk.beforeCandidateSave=null;
            assertNotNull("race",reissued.get());
            keptPeer(p.m,restored);
            assertArrayEquals(reissued.get().encode(),group(p.m).peerCertificate.encode());
            assertNull(group(p.m).pendingRenewal(id));
            assertEquals(1,AdminRemovalWindowTest.logs(p.m,REPLACED));
            assertTrue(p.a.endpoint().isEstablished(group(p.m).id())&&p.m.endpoint().isEstablished(group(p.a).id()));
        }
    }
    /**
     * 保存した相手の証明書の署名者が、一覧に UNKNOWN の項目で残るときは捨てない（旧い管理者の鍵の署名の証明書。04 §4.5）。保存し直しても残る。
     * <p>
     * When the signer of the saved peer's certificate remains in the list as an UNKNOWN entry, the peer is not dropped (a certificate signed by the legacy administrator key, 04 §4.5). It stays after saving again.
     */
    @Test public void peerSignedByAnUnknownEntryIsNotDropped()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            AdminRemovalWindowTest.ticks(3,p.a,p.m);
            var m=group(p.m);var binding=m.state.administrators().binding(m.peerCertificate.signer());
            assertNotNull(binding);assertEquals(AdminBinding.State.UNKNOWN,binding.state());
            var certificate=m.peerCertificate;
            p.m.disk.save(m);AdminRemovalWindowTest.ticks(3,p.a,p.m);
            assertSame(certificate,m.peerCertificate);assertFalse(m.signerRemovedPeerForgotten);
            try(var saved=p.m.disk.load(LanControllerHarness.CLOCK)){assertNotNull(saved.peerCertificate);}
            assertEquals(0,AdminRemovalWindowTest.logs(p.m,DROPPED));
        }
    }
}
