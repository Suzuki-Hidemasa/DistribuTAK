// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * DTAK-11 AC#2: 控えを出して別の EUD で戻し、その EUD が管理者として動くこと（段階 1・名簿の待ち・段階 2・N+3。04 §8.1）。
 * <p>
 * DTAK-11 AC#2: show the backup, restore it on another EUD, and that EUD acts as an administrator (stage 1, directory wait, stage 2 and N+3, 04 §8.1).
 */
public class AdminRestoreEndToEndTest {
    static LanGroup group(LanControllerHarness h)throws Exception{return UnknownOnlineTest.group(h);}
    @Test public void restoredDeviceRemovesRestoredKeyPublishesNextVersionAndAdministers()throws Exception{
        try(var p=AdminRestoreStageOneTest.ready()){
            long n=group(p.m).state.administrators().version();
            byte[] restoredKey=Crypto.ed25519Public(group(p.a).administratorSecret);
            AdminRestoreStageOneTest.restore(p,AdminRestoreStageOneTest.backupOf(p.a));
            LanProofRenewalTest.until(()->group(p.a).state.administrators().version()==n+1,p.a,p.m);
            // 名簿の待ち: 件数を出し、押すまで段階 2 へ進まない。
            // Directory wait: the count is shown and stage 2 does not start until pressed.
            for(int i=0;i<5;i++){p.a.tick();p.m.tick();}
            assertEquals(n+1,group(p.m).state.administrators().version());
            assertTrue(p.m.ui.last.stageTwo);assertTrue(p.m.ui.last.text.contains("段階 2 を待っています"));
            // 証明書を出し直すには、前の発行より時計が進んでいる必要がある（試験の時計は止まっている）。
            // Reissuing certificates needs the clock to be past the previous issue (the test clock is fixed).
            p.wall.now.incrementAndGet();
            p.m.ui.confirmation=null;
            p.m.controller.beginStageTwo(p.m.controller.ticket());p.m.drain();
            assertNotNull(p.m.ui.confirmation);
            p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
            // 段階 2 で N+2、すぐあとに N+3。
            // N+2 in stage 2, then N+3 right after it.
            LanProofRenewalTest.until(()->group(p.m).state.administrators().version()==n+3,p.a,p.m);
            var m=group(p.m);
            assertTrue(m.isAdministrator());assertFalse(m.state.administrators().hasEntry(restoredKey));
            assertEquals(1,m.state.administrators().entries().size());
            assertFalse(p.m.ui.last.stageTwo);
            try(var saved=p.m.disk.load(p.wall)){
                assertTrue(saved.isAdministrator());assertEquals(n+3,saved.state.administrators().version());
                assertArrayEquals(Crypto.ed25519Public(m.administratorSecret),Crypto.ed25519Public(saved.administratorSecret));
            }
            // 元の管理者の端末も N+3 まで進み、管理者でなくなる。
            // The original administrator's device also reaches N+3 and is no longer an administrator.
            LanProofRenewalTest.until(()->group(p.a).state.administrators().version()==n+3,p.a,p.m);
            assertFalse(group(p.a).isAdministrator());
            // 戻した端末が管理の操作（グループの鍵の入れ替え）を行える。
            // The restored device can perform a management operation (group key rotation).
            long keyVersion=group(p.m).keyVersion;
            p.m.ui.confirmation=null;
            p.m.controller.rotateKey(p.m.controller.ticket());p.m.drain();
            assertNotNull(p.m.ui.confirmation);
            p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
            assertTrue(group(p.m).keyVersion>keyVersion);
            // 元の端末も、戻した端末が入れ替えた鍵を受ける。
            // The original device also receives the key that the restored device rotated.
            LanProofRenewalTest.until(()->group(p.a).keyVersion==group(p.m).keyVersion,p.a,p.m);
            for(String line:p.m.logs)assertFalse(line.contains("admin-key"));
        }
    }
}
