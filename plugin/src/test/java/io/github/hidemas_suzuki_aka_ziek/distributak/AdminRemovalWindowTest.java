// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 鍵を外した版のあとに、版を 1 つだけ進めて同じ版の勝ち直しの窓を閉じる決まり（N+3。04 §8.1・§4.5。2026-12-05 の利用者の決定）と、
 * 段階 2 の待ち・戻した鍵の覚えの扱い。
 * <p>
 * The rule that, after a version that removed keys, advances the version by exactly one to close the same-version win-back window (N+3, 04 §8.1 and §4.5, the user's decision of 2026-12-05),
 * and the handling of the stage-2 wait and of the restored-key memory.
 */
public class AdminRemovalWindowTest {
    static LanGroup group(LanControllerHarness h)throws Exception{return UnknownOnlineTest.group(h);}
    static long version(LanControllerHarness h)throws Exception{return group(h).state.administrators().version();}
    static void ticks(int count,LanControllerHarness... nodes){for(int i=0;i<count;i++)for(var node:nodes)node.tick();}
    /**
     * 段階 1 を終え、元の端末も N+1 を受けたところまで進める。
     * <p>
     * Runs stage 1 until the original device has also accepted N+1.
     */
    static long restored(UnknownOnlineTest.Pair p)throws Exception{
        long n=version(p.m);
        AdminRestoreStageOneTest.restore(p,AdminRestoreStageOneTest.backupOf(p.a));
        LanProofRenewalTest.until(()->version(p.a)==n+1,p.a,p.m);
        return n;
    }
    static int count(String text){
        var matcher=java.util.regex.Pattern.compile(LanController.STAGE_TWO_PEERS+"(\\d+) 件").matcher(text);
        assertTrue(text,matcher.find());return Integer.parseInt(matcher.group(1));
    }
    static long logs(LanControllerHarness h,String line){return h.logs.stream().filter(line::equals).count();}
    static final String NEXT="LAN_ADMIN_NEXT_VERSION",NEXT_FAILED="LAN_ADMIN_NEXT_VERSION_FAILED";
    static void confirmStageTwo(UnknownOnlineTest.Pair p)throws Exception{
        // 証明書を出し直すには、前の発行より時計が進んでいる必要がある（試験の時計は止まっている）。
        // Reissuing certificates needs the clock to be past the previous issue (the test clock is fixed).
        p.wall.now.incrementAndGet();
        p.m.ui.confirmation=null;
        p.m.controller.beginStageTwo(p.m.controller.ticket());p.m.drain();
        assertNotNull(p.m.ui.confirmation);
        p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
    }

    @Test public void ordinaryRemovalIsFollowedByExactlyOneMoreVersion()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            long n=version(p.a);
            p.a.controller.confirmUnknown(p.ask());p.a.drain();
            LanProofRenewalTest.until(()->version(p.a)==n+2,p.a,p.m);
            LanProofRenewalTest.until(()->version(p.m)==n+2,p.a,p.m);
            // N+3 は対応を変えない。そのあとは鍵が減っていないので、もう出さない。
            // N+3 does not change bindings. Afterwards no key was removed, so nothing more is published.
            var removal=group(p.a).state.administratorsAt(n+1);var next=group(p.a).state.administrators();
            assertEquals(removal.entries().size(),next.entries().size());
            for(byte[] key:removal.entries())assertTrue(next.hasEntry(key));
            ticks(30,p.a,p.m);
            assertEquals(n+2,version(p.a));assertEquals(n+2,version(p.m));
            try(var saved=p.a.disk.load(p.wall)){assertEquals(n+2,saved.state.administrators().version());}
        }
    }
    @Test public void stageTwoPublishesNPlusThreeAndDoesNotShowCancellation()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            long published=logs(p.a,NEXT);
            confirmStageTwo(p);
            LanProofRenewalTest.until(()->version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->version(p.a)==n+3,p.a,p.m);
            ticks(30,p.a,p.m);
            assertEquals(n+3,version(p.m));
            // 自分が外された管理者（元の端末）は、次の版を出さない。
            // The administrator that was itself removed (the original device) does not publish the next version.
            assertEquals(published,logs(p.a,NEXT));assertFalse(group(p.a).isAdministrator());
            for(String text:p.m.ui.statusTexts)assertFalse(text.contains("操作を取り消しました"));
            assertTrue(p.m.ui.last.text.contains("次の版も出しました"));
        }
    }
    /**
     * N+3 の保存の前に失敗しても、N+2 は残り、取り消しの文は出ない。少し待つと自動で出し直す。
     * <p>
     * If N+3 fails before its save, N+2 stays and no cancellation text is shown. After a short wait it is published again automatically.
     */
    @Test public void failureBeforeSavingNPlusThreeRetriesAutomatically()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            var failNext=new AtomicBoolean();var failing=new AtomicBoolean(true);
            p.m.disk.afterCandidateSave=snapshot->failNext.set(true);
            p.m.disk.beforeCandidateSave=()->{if(failNext.get()&&failing.get())throw new IllegalStateException("保存の前に中断しました");};
            confirmStageTwo(p);
            LanProofRenewalTest.until(()->version(p.m)==n+2&&p.m.ui.last.text.contains("次の版を出せませんでした"),p.a,p.m);
            assertNotNull(p.m.endpoint());
            assertFalse((boolean)LanControllerHarness.field(p.m.controller,"committedNotApplied"));
            for(String text:p.m.ui.statusTexts)assertFalse(text.contains("操作を取り消しました"));
            // 出し直しは 60 秒に 1 回まで。待つ間は試さない。
            // Retries happen at most once per 60 s. Nothing is tried while waiting.
            long failures=logs(p.m,NEXT_FAILED);assertTrue(failures>=1);
            ticks(5,p.m);
            assertEquals(n+2,version(p.m));assertEquals(failures,logs(p.m,NEXT_FAILED));
            p.m.offset.addAndGet(LanController.WINDOW_RETRY_NANOS/2);ticks(3,p.m);
            assertEquals(failures,logs(p.m,NEXT_FAILED));
            p.m.offset.addAndGet(LanController.WINDOW_RETRY_NANOS/2);ticks(1,p.m);
            assertEquals(failures+1,logs(p.m,NEXT_FAILED));ticks(3,p.m);assertEquals(failures+1,logs(p.m,NEXT_FAILED));
            assertEquals(n+2,version(p.m));
            failing.set(false);
            p.m.offset.addAndGet(LanController.WINDOW_RETRY_NANOS);
            LanProofRenewalTest.until(()->version(p.m)==n+3,p.a,p.m);
            LanProofRenewalTest.until(()->version(p.a)==n+3,p.a,p.m);
        }
    }
    /**
     * N+3 の保存のあとに失敗したら、ほかの管理の操作と同じく通信を止める。読み直すと N+3 がある。
     * <p>
     * If N+3 fails after its save, the network stops as with other management operations. Reloading shows N+3.
     */
    @Test public void failureAfterSavingNPlusThreeStops()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            var saves=new java.util.concurrent.atomic.AtomicInteger();
            p.m.disk.afterCandidateSave=snapshot->{if(saves.incrementAndGet()==2)throw new IllegalStateException("保存のあとに中断しました");};
            confirmStageTwo(p);
            LanProofRenewalTest.until(()->p.m.endpoint()==null,p.a,p.m);
            assertTrue((boolean)LanControllerHarness.field(p.m.controller,"committedNotApplied"));
            try(var saved=p.m.disk.load(p.wall)){assertEquals(n+3,saved.state.administrators().version());}
        }
    }
    /**
     * N+2 のあと N+3 を出す前に ATAK が終わっても、起動し直すと決まりで N+3 を出し、元の端末にも届く。
     * <p>
     * If ATAK ends after N+2 but before N+3, the rule publishes N+3 after a restart, and it reaches the original device too.
     */
    @Test public void restartAfterNPlusTwoPublishesNPlusThree()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            var failNext=new AtomicBoolean();
            p.m.disk.afterCandidateSave=snapshot->failNext.set(true);
            p.m.disk.beforeCandidateSave=()->{if(failNext.get())throw new IllegalStateException("保存の前に中断しました");};
            confirmStageTwo(p);
            LanProofRenewalTest.until(()->version(p.m)==n+2&&p.m.ui.last.text.contains("次の版を出せませんでした"),p.a,p.m);
            LanProofRenewalTest.until(()->version(p.a)==n+2,p.a,p.m);
            p.m.controller.close();p.m.drain();
            p.m.disk.afterCandidateSave=null;p.m.disk.beforeCandidateSave=null;
            try(var again=new LanControllerHarness(p.m.disk,CotPort.NONE,p.wall)){
                LanProofRenewalTest.until(()->version(again)==n+3,p.a,again);
                LanProofRenewalTest.until(()->version(p.a)==n+3,p.a,again);
                ticks(30,p.a,again);
                assertEquals(n+3,version(again));
            }
        }
    }
    @Test public void waitTextAfterTheLimitAndConsistentCounts()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            restored(p);
            ticks(3,p.a,p.m);
            assertTrue(p.m.ui.last.text.contains("段階 2 を待っています。切り替えを待つ接続中の相手: 1 件"));
            assertFalse(p.m.ui.last.text.contains("600 秒"));
            // 確かめの画面の件数も、同じ時点の待ちの文と同じ数え方になる。
            // The count on the confirmation screen uses the same counting as the wait text at the same moment.
            p.wall.now.incrementAndGet();
            p.m.controller.beginStageTwo(p.m.controller.ticket());p.m.drain();
            String confirmText=p.m.ui.managementTexts.get(p.m.ui.managementTexts.size()-1);
            assertTrue(confirmText,confirmText.contains("切り替えを待つ接続中の相手: 1 件"));
            p.m.controller.cancelManagement();p.m.drain();
            p.m.offset.addAndGet(LanController.STAGE_TWO_WAIT_NANOS);
            ticks(1,p.m);
            assertTrue(p.m.ui.last.text.contains("待ちの上限（600 秒）を過ぎました"));
            // 自動では進まない。
            // It does not proceed automatically.
            assertTrue(p.m.ui.last.stageTwo);
            // 上限を過ぎた時点でも、待ちの文と確かめの画面の件数は同じ。
            // Even after the limit, the wait text and the confirmation screen show the same count.
            int waiting=count(p.m.ui.last.text);
            p.m.controller.beginStageTwo(p.m.controller.ticket());p.m.drain();
            assertEquals(waiting,count(p.m.ui.managementTexts.get(p.m.ui.managementTexts.size()-1)));
        }
    }
    /**
     * 元の端末がいないときの段階 2（2026-12-05 の利用者の決定）: 保存した相手の証明書（元の端末のもの）は戻した鍵の署名なので、
     * N+2 の保存で、その相手を捨てる。段階 2 は終わり、N+3 まで進む。読み直しても相手は無く、止まりもしない。
     * <p>
     * Stage 2 without the original device (the user's decision of 2026-12-05): the saved peer certificate (the original device's) is signed by the restored key,
     * so the N+2 save drops that peer. Stage 2 completes and proceeds to N+3. After reloading, there is no peer and nothing is blocked.
     */
    @Test public void stageTwoWithoutTheOriginalDeviceDropsItAndReachesNPlusThree()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            p.a.controller.close();p.a.drain();
            // つなぎ直して、元の端末とのセッションが無い状態にする（開始時に接続中の相手は、手順が待ち続けるため）。
            // Reconnect so that there is no session with the original device (the procedure keeps waiting for peers connected at its start).
            p.m.controller.disconnect();p.m.drain();
            p.m.controller.connect();p.m.drain();
            LanProofRenewalTest.until(()->p.m.ui.last.stageTwo&&p.m.ui.last.text.contains("切り替えを待つ接続中の相手: 0 件"),p.m);
            assertNotNull(group(p.m).peerCertificate);
            confirmStageTwo(p);
            LanProofRenewalTest.until(()->version(p.m)==n+3,p.m);
            ticks(5,p.m);
            assertEquals(n+3,version(p.m));assertFalse(p.m.ui.last.stageTwo);assertNotNull(p.m.endpoint());
            assertNull(group(p.m).peerCertificate);
            for(String text:p.m.ui.statusTexts)assertFalse(text.contains("操作を取り消しました"));
            assertTrue(p.m.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.SIGNER_REMOVED_PEER)));
            // 捨てたあと、定期の処理が同じ相手を保存し直して捨て直すことを繰り返さない（保存の番号が進まず、印と文が残る）。
            // After the drop, periodic processing does not keep re-saving and re-dropping the same peer (the save number stays, the mark and the text remain).
            long sequence=group(p.m).saveSeq;
            ticks(10,p.m);
            assertEquals(sequence,group(p.m).saveSeq);assertNull(group(p.m).peerCertificate);
            assertTrue(group(p.m).signerRemovedPeerForgotten);assertTrue(p.m.ui.last.text.contains(LanController.SIGNER_REMOVED_PEER));
            try(var saved=p.m.disk.load(p.wall)){
                assertEquals(n+3,saved.state.administrators().version());assertNull(saved.peerCertificate);
                assertFalse(saved.storageBlocked);assertTrue(saved.isAdministrator());
            }
        }
    }
    /**
     * 新しい鍵が一覧から外れたら（競合の N+1 に負けた・ほかの管理者が外した）、戻した鍵の覚えを消し、段階 2 のボタンと文を出さない。
     * <p>
     * When the new key leaves the list (lost to a competing N+1 or removed by another administrator), the restored-key memory is cleared and the stage-2 button and text are hidden.
     */
    @Test public void newKeyLeavingTheListForgetsTheRestoredKey()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);
            ticks(2,p.m);assertTrue(p.m.ui.last.stageTwo);
            // A の秘密を持つ者が、新しい鍵を外した N+2 を作る（A は N+1 にいるので鎖はつながる）。
            // Someone holding A's secret builds N+2 that removes the new key (A is in N+1, so the chain holds).
            var m=group(p.m);var current=m.state.administrators();
            byte[] aSecret=group(p.a).administratorSecret;byte[] aKey=Crypto.ed25519Public(aSecret);
            var removal=AdminRecords.administrators(m.groupId,n+2,p.wall.millis(),java.util.List.of(current.binding(aKey)),aSecret);
            assertTrue(m.state.acceptAdministrators(removal,v->fail()));
            ticks(2,p.m);
            assertFalse(p.m.ui.last.stageTwo);assertFalse(p.m.ui.last.text.contains("段階 2 を待っています"));
            p.m.controller.beginStageTwo(p.m.controller.ticket());p.m.drain();
            assertNull(p.m.ui.confirmation);
        }
    }
    /**
     * 通信を止めてつなぎ直しても、段階 2 の待ちは残る。消去すると消える。
     * <p>
     * The stage-2 wait survives stopping and reconnecting the network. Erasing clears it.
     */
    @Test public void reconnectKeepsAndEraseClearsTheStageTwoWait()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            restored(p);
            p.m.controller.disconnect();p.m.drain();
            assertNull(p.m.endpoint());assertFalse(p.m.ui.last.stageTwo);
            p.m.controller.connect();p.m.drain();
            LanProofRenewalTest.until(()->p.m.ui.last.stageTwo,p.a,p.m);
            assertNotNull(group(p.m).restored.key());
            p.m.controller.erase();p.m.drain();
            // 覚えはグループの保存にあるので、消去でグループと一緒に消える。
            // The memory lives in the group's save, so erasing removes it together with the group.
            assertNull(LanControllerHarness.field(p.m.controller,"group"));assertTrue(p.m.disk.erased);
        }
    }
    /**
     * 他の管理者が署名した、鍵を減らした版を受けただけの管理者は、次の版を出さない（N+3 は署名した管理者だけが出す）。
     * 段階 1 のあと、元の端末（A）に、B が自分（B）を外して A だけを残す N+2 を受けさせる。
     * <p>
     * An administrator that only received a key-removing version signed by another administrator does not publish the next version (only the signer publishes N+3).
     * After stage 1, the original device (A) receives N+2 in which B removes itself and keeps only A.
     */
    @Test public void administratorThatOnlyReceivedARemovalDoesNotPublish()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);ticks(3,p.a);
            long published=logs(p.a,NEXT);
            var a=group(p.a);var current=a.state.administrators();
            byte[] bSecret=group(p.m).administratorSecret;byte[] own=Crypto.ed25519Public(a.administratorSecret);
            var removal=AdminRecords.administrators(a.groupId,n+2,p.wall.millis(),java.util.List.of(current.binding(own)),bSecret);
            assertTrue(a.state.acceptAdministrators(removal,v->fail()));
            ticks(10,p.a);
            assertNotNull(p.a.ui.last.text,group(p.a));
            assertEquals(n+2,version(p.a));assertEquals(published,logs(p.a,NEXT));assertTrue(group(p.a).isAdministrator());
        }
    }
    /**
     * 同じ版で自分の外しが負けた管理者は、次の版を出さない（最新の版の署名者が自分でないため）。
     * 元の端末（A）が自分の N+2（B を外す）を持ったあと、あとの署名時刻で順位が上の B の N+2'（B が自分を外す）を受ける。
     * <p>
     * An administrator whose own removal lost at the same version does not publish the next version (the latest version is not signed by itself).
     * After the original device (A) holds its own N+2 (removing B), it receives B's N+2' (B removing itself) with a later signing time that ranks higher.
     */
    @Test public void administratorThatLostAtTheSameVersionDoesNotPublish()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);ticks(3,p.a);
            long published=logs(p.a,NEXT);
            var a=group(p.a);var current=a.state.administrators();
            byte[] bSecret=group(p.m).administratorSecret;byte[] own=Crypto.ed25519Public(a.administratorSecret);
            var keep=java.util.List.of(current.binding(own));
            // 間に定期の処理を挟まずに、続けて受ける。
            // Receive both in a row without periodic processing in between.
            var mine=AdminRecords.administrators(a.groupId,n+2,p.wall.millis(),keep,a.administratorSecret);
            var winner=AdminRecords.administrators(a.groupId,n+2,p.wall.millis()+1,keep,bSecret);
            assertTrue(a.state.acceptAdministrators(mine,v->fail()));assertTrue(a.state.acceptAdministrators(winner,v->fail()));
            ticks(10,p.a);
            assertNotNull(p.a.ui.last.text,group(p.a));
            assertEquals(n+2,version(p.a));assertArrayEquals(winner.encode(),group(p.a).state.administrators().encode());
            assertEquals(published,logs(p.a,NEXT));
        }
    }
    /**
     * 上の 2 つの試験の対照: 同じ注入の形で、自分の外し（N+2）だけを持つと、決まりで次の版を出す。
     * <p>
     * Control for the two tests above: with the same injection, holding only our own removal (N+2) makes the rule publish the next version.
     */
    @Test public void ownRemovalAloneIsFollowedByTheNextVersion()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=restored(p);ticks(3,p.a);
            long published=logs(p.a,NEXT);
            var a=group(p.a);var current=a.state.administrators();byte[] own=Crypto.ed25519Public(a.administratorSecret);
            var mine=AdminRecords.administrators(a.groupId,n+2,p.wall.millis(),java.util.List.of(current.binding(own)),a.administratorSecret);
            assertTrue(a.state.acceptAdministrators(mine,v->fail()));
            ticks(10,p.a);
            assertEquals(n+3,version(p.a));assertEquals(published+1,logs(p.a,NEXT));
        }
    }
    /**
     * 消去の途中で保存先の消去が失敗しても、グループを手放し、戻した鍵の覚えもグループと一緒に手放す（段階 2 のボタンも出ない）。
     * <p>
     * Even if erasing the storage fails midway, the group is released and the restored-key memory with it (the stage-2 button is not shown either).
     */
    @Test public void failedEraseStillReleasesTheGroupWithTheRestoredMemory()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            restored(p);
            var g=group(p.m);assertNotNull(g.restored.key());
            p.m.disk.afterStop=()->{throw new IllegalStateException("消去の途中で失敗しました");};
            p.m.controller.erase();p.m.drain();
            // グループを手放し、覚えもグループと一緒に手放す（保存は消去が失敗した所まで残り、ほかの所属の値と同じ扱いになる）。
            // The group is released and the memory with it (the save remains as far as the erase failed, handled like the other membership values).
            assertNull(LanControllerHarness.field(p.m.controller,"group"));assertFalse(p.m.ui.last.stageTwo);
        }
    }
    /**
     * 段階 2 を終えた印が、窓が開かないまま残らない。あとのふつうの外しの N+3 で「戻した鍵を外し…」と出さない。
     * <p>
     * The stage-2-finished mark does not linger while the window never opens, so a later ordinary removal's N+3 does not say "removed the restored key...".
     */
    @Test public void stageTwoFinishedMarkDoesNotLingerWithoutAWindow()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            ticks(3,p.a);
            var field=LanController.class.getDeclaredField("stageTwoFinished");field.setAccessible(true);
            field.set(p.a.controller,true);
            ticks(2,p.a);
            assertFalse((boolean)field.get(p.a.controller));
        }
    }
    /**
     * 画素から読んだ控えの文字列の本体は、どちらの端末の記録・状態の文にも出ない（AC#6）。
     * <p>
     * The body of the backup string read from the pixels appears in neither device's log nor status text (AC#6).
     */
    @Test public void backupBodyNeverAppearsInLogsOrStatus()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            p.a.controller.showAdminBackup(p.a.controller.ticket(),512);p.a.drain();
            String text=InvitationQr.decode(p.a.ui.backupPixels,512,512,value->value);
            String body=text.substring(text.indexOf('#')+1);
            assertTrue(body.length()>32);
            AdminRestoreStageOneTest.restore(p,AdminBackupScreenTest.read(p.a.ui.backupPixels));
            ticks(5,p.a,p.m);
            for(var node:java.util.List.of(p.a,p.m)){
                for(String line:node.logs)assertFalse(line.contains(body));
                for(String status:node.ui.statusTexts)assertFalse(status.contains(body));
            }
        }
    }
}
