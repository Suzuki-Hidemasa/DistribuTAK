// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminBinding;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import java.util.ArrayList;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 戻した鍵の覚えを保存して起動のときに戻すことと、外した戻した鍵が一覧に戻ったときの警告と段階 2 のやり直し（04 §8.1。2026-12-05 の利用者の決定 A）。
 * <p>
 * Saving the restored-key memory and bringing it back at startup, and the warning and redo of stage 2 when a removed restored key is back in the list (04 §8.1, the user's decision A of 2026-12-05).
 */
public class RestoredKeyMemoryTest {
    static LanGroup group(LanControllerHarness h)throws Exception{return UnknownOnlineTest.group(h);}
    static long version(LanControllerHarness h)throws Exception{return group(h).state.administrators().version();}
    static void confirmStageTwo(UnknownOnlineTest.Pair p,LanControllerHarness h)throws Exception{
        // 証明書を出し直すには、前の発行より時計が進んでいる必要がある（試験の時計は止まっている）。
        // Reissuing certificates needs the clock to be past the previous issue (the test clock is fixed).
        p.wall.now.incrementAndGet();
        h.ui.confirmation=null;
        h.controller.beginStageTwo(h.controller.ticket());h.drain();
        assertNotNull(h.ui.confirmation);
        h.controller.confirmManagement(h.ui.confirmation);h.drain();
    }
    static boolean removed(LanGroup g,byte[] key){return g.restored.removed().stream().anyMatch(k->Crypto.equal(k,key));}
    private void restartAfterStageOne(long skipMillis)throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            byte[] restoredKey=Crypto.ed25519Public(group(p.a).administratorSecret);
            try(var saved=p.m.disk.load(p.wall)){
                assertArrayEquals(restoredKey,saved.restored.key());assertEquals(2,saved.restored.records().size());
            }
            p.m.controller.close();p.m.drain();
            p.wall.now.addAndGet(skipMillis);
            try(var again=new LanControllerHarness(p.m.disk,io.github.hidemas_suzuki_aka_ziek.distributak.CotPort.NONE,p.wall)){
                LanProofRenewalTest.until(()->again.ui.last!=null&&again.ui.last.stageTwo,p.a,again);
                assertArrayEquals(restoredKey,group(again).restored.key());
                confirmStageTwo(p,again);
                LanProofRenewalTest.until(()->version(again)==n+3,p.a,again);
                var g=group(again);
                assertFalse(g.state.administrators().hasEntry(restoredKey));
                assertNull(g.restored.key());assertTrue(removed(g,restoredKey));
                try(var saved=again.disk.load(p.wall)){assertNull(saved.restored.key());assertTrue(removed(saved,restoredKey));}
            }
        }
    }
    @Test public void restartAfterStageOneStillOffersStageTwo()throws Exception{restartAfterStageOne(0);}
    /**
     * 段階 1 の保存のあと、記録を出す前に止まっても（04 §8.1 の未決 (a)）、保存した覚え（戻した鍵と記録 2 件）は残り、起動し直すと段階 2 のボタンが出る。
     * 起動し直したあとに元の端末が N+1 を受けるかは、この試験ではセッションがつながらず確かめられていない（04 §8.1）。
     * <p>
     * Even if stage 1 stops after its save and before publishing the records (open item (a) of 04 §8.1), the saved memory (restored key and two records) remains and a restart shows the stage-2 button.
     * Whether the original device accepts N+1 after the restart is not verified, because the session did not connect in this test (04 §8.1).
     */
    @Test public void stopAfterStageOneSaveKeepsTheMemoryForRestart()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=version(p.m);
            var backup=AdminRestoreStageOneTest.backupOf(p.a);
            p.m.disk.afterMembership=()->{throw new IllegalStateException("保存後に中断しました");};
            AdminRestoreStageOneTest.restore(p,backup);
            LanProofRenewalTest.until(()->p.m.endpoint()==null,p.a,p.m);
            AdminRemovalWindowTest.ticks(5,p.a);
            assertEquals(n,version(p.a));
            p.m.controller.close();p.m.drain();
            p.m.disk.afterMembership=()->{};
            try(var saved=p.m.disk.load(p.wall)){assertEquals(2,saved.restored.records().size());}
            try(var again=new LanControllerHarness(p.m.disk,io.github.hidemas_suzuki_aka_ziek.distributak.CotPort.NONE,p.wall)){
                LanProofRenewalTest.until(()->again.ui.last!=null&&again.ui.last.stageTwo,again);
                assertEquals(n+1,version(again));assertEquals(2,group(again).restored.records().size());
            }
        }
    }
    /**
     * 記録の期限（24 時間）を過ぎてから起動し直しても、段階 2 は進められる。
     * <p>
     * Even when restarting after the record lifetime (24 hours), stage 2 can proceed.
     */
    @Test public void restartPastTheRecordLifetimeStillOffersStageTwo()throws Exception{restartAfterStageOne(25L*3600*1000);}
    /**
     * 段階 2 で外した戻した鍵が、あとの版で一覧に戻ったら、固定文の警告を出し、段階 2 をやり直せる。やり直すと警告は消える。
     * <p>
     * When the restored key removed in stage 2 is back in the list in a later version, a fixed warning is shown and stage 2 can be redone. Redoing it clears the warning.
     */
    @Test public void returnedRestoredKeyWarnsAndStageTwoCanBeRedone()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=AdminRemovalWindowTest.restored(p);
            var oldList=group(p.m).state.administratorsAt(n+1);
            byte[] restoredKey=Crypto.ed25519Public(group(p.a).administratorSecret);
            AdminRemovalWindowTest.confirmStageTwo(p);
            LanProofRenewalTest.until(()->version(p.m)==n+3&&version(p.a)==n+3,p.a,p.m);
            assertTrue(removed(group(p.m),restoredKey));
            for(String text:p.m.ui.statusTexts)assertFalse(text.contains(LanController.RESTORED_KEY_RETURNED));
            // 元の端末を止め、つなぎ直して、段階 2 の手順が待つ相手をなくす。
            // Stop the original device and reconnect, so that the stage-2 procedure has no peer to wait for.
            p.a.controller.close();p.a.drain();
            p.m.controller.disconnect();p.m.drain();p.m.controller.connect();p.m.drain();
            // 同じ版の勝ち直しなどで、戻した鍵が一覧に戻った形を作る（自分の鍵の署名の N+4 に、前の対応を戻す）。
            // Build the shape where the restored key is back in the list, as after a same-version win-back (N+4 signed by our key with the earlier binding put back).
            var m=group(p.m);var current=m.state.administrators();
            var bindings=new ArrayList<AdminBinding>(current.bindings());bindings.add(oldList.binding(restoredKey));
            var back=AdminRecords.administrators(m.groupId,n+4,p.wall.millis(),bindings,m.administratorSecret);
            assertTrue(m.state.acceptAdministrators(back,v->fail()));
            AdminRemovalWindowTest.ticks(3,p.m);
            assertTrue(p.m.ui.last.text,p.m.ui.last.text.contains(LanController.RESTORED_KEY_RETURNED));
            assertTrue(p.m.ui.last.stageTwo);
            confirmStageTwo(p,p.m);
            LanProofRenewalTest.until(()->version(p.m)==n+6,p.m);
            AdminRemovalWindowTest.ticks(3,p.m);
            assertFalse(group(p.m).state.administrators().hasEntry(restoredKey));
            assertFalse(p.m.ui.last.text.contains(LanController.RESTORED_KEY_RETURNED));assertFalse(p.m.ui.last.stageTwo);
            assertTrue(removed(group(p.m),restoredKey));
        }
    }
}
