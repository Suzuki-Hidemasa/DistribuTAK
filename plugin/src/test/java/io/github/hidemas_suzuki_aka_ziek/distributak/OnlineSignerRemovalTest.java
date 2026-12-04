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
 * <p>
 * When both devices are online during a removal (stage 2 and the ordinary "remove administrator"), the saved peer is not dropped (04 §4.5),
 * because both the issuing and the receiving side's saved slot switches to the reissued certificate before the N+2 save (as observed with this test's pacing; 04 §4.5 records that, depending on timing, N+2 may arrive before the switch).
 * So that a re-save after a drop is not missed, the drop log ({@code LAN_SIGNER_REMOVED_PEER}, emitted before the peer is saved again) and the screen text are checked too.
 * When the same identity as the dropped peer remains with a valid new certificate, it is registered again as the saved peer automatically (the user's decision B of 2026-12-05).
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
    @Test public void onlineStageTwoKeepsBothSavedPeers()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            byte[] restored=Crypto.ed25519Public(group(p.a).administratorSecret);
            AdminRemovalWindowTest.confirmStageTwo(p);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->AdminRemovalWindowTest.version(p.a)==n+3,p.a,p.m);
            AdminRemovalWindowTest.ticks(10,p.a,p.m);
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
    static AdminRecords.Record dropDuringOnlineStageTwo(UnknownOnlineTest.Pair p)throws Exception{
        AdminRemovalWindowTest.restored(p);
        var old=group(p.m).peerCertificate;
        var armed=new java.util.concurrent.atomic.AtomicBoolean(true);var dropped=new java.util.concurrent.atomic.AtomicBoolean();
        p.m.disk.beforeCandidateSave=()->{
            try{if(armed.getAndSet(false)){group(p.m).peerCertificate=old;}}catch(Exception e){throw new IllegalStateException(e);}
        };
        p.m.disk.afterCandidateSave=snapshot->{
            try{if(group(p.m).signerRemovedPeerForgotten){dropped.set(true);}}catch(Exception e){throw new IllegalStateException(e);}
        };
        AdminRemovalWindowTest.confirmStageTwo(p);
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(8);
        while(!dropped.get()){
            assertTrue("drop timed out",System.nanoTime()<end);
            for(var node:java.util.List.of(p.a,p.m)){node.offset.addAndGet(100_000_000L);node.tick();if(dropped.get()){break;}}
            Thread.sleep(5);
        }
        p.m.disk.beforeCandidateSave=null;p.m.disk.afterCandidateSave=null;
        var m=group(p.m);
        assertNull(m.peerCertificate);assertTrue(m.signerRemovedPeerForgotten);
        try(var saved=p.m.disk.load(p.wall)){assertNull(saved.peerCertificate);}
        return old;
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
     * 決定 B（起動し直したとき。今の動きとして固定する。直し方は決まっていない）: 捨てたあと、保存し直す前に ATAK を起動し直すと、口の期待と核の表が消え、保存の枠も空なので、
     * 起動し直した側からは接続を始めず、相手が接続し直しても握手を受けない。保存の相手は戻らず、入り直しが要る。捨てた印は保存しないので、捨てた文も出ない。
     * <p>
     * Decision B (after a restart; pinned as the current behaviour, how to fix it is undecided): if ATAK restarts after the drop and before the peer is saved again, the endpoint's expectation and the core table are gone
     * and the saved slot is empty, so the restarted side neither starts a connection nor accepts the handshake when the peer reconnects. The saved peer does not come back and a rejoin is needed.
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
                // 相手（A）が通信を止めて始め直しても、握手は通らない。
                // Even when the peer (A) stops and restarts its network, the handshake does not complete.
                p.a.controller.disconnect();p.a.drain();p.a.controller.connect();p.a.drain();
                for(int i=0;i<20;i++){p.a.offset.addAndGet(1_000_000_000L);again.offset.addAndGet(1_000_000_000L);AdminRemovalWindowTest.ticks(3,p.a,again);}
                assertNull(group(again).peerCertificate);assertTrue(again.endpoint().knownPeers().isEmpty());
                assertFalse(p.a.endpoint().isEstablished(group(again).id()));
            }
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
