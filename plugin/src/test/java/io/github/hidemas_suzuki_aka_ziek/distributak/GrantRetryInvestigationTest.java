// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class GrantRetryInvestigationTest {
    private void retry(boolean failure,boolean direct)throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            AdministrationButtonsTest.prepare(p);p.m.controller.requestAdministration(p.m.controller.ticket());p.m.drain();
            p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
            LanProofRenewalTest.until(()->!((Map<?,?>)LanControllerHarness.field(p.a.controller,"administrationRequests")).isEmpty(),p.a,p.m);
            var a=UnknownOnlineTest.group(p.a);var member=UnknownOnlineTest.group(p.m);var basis=a.state.administrators();
            var service=(GroupAdministration)LanControllerHarness.field(p.a.controller,"incomingAdministration");
            var sessions=(SessionManager)LanControllerHarness.field(p.a.controller,"managedSessions");
            var candidate=service.approve(sessions,member.id());
            var bridge=AdminRecords.administrators(a.groupId,basis.version()+1,p.wall.millis(),basis.bindings(),a.administratorSecret);
            assertTrue(a.state.acceptAdministrators(bridge,v->fail()));p.a.disk.save(a);
            var grant=AdminRecords.administrators(a.groupId,bridge.version()+1,p.wall.millis(),candidate.administrators().bindings(),a.administratorSecret);
            var future=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,a.groupId,a.administratorSecret,grant,0,
                    bridge.version(),Crypto.blake2s(bridge.signedBytes()),p.wall.millis(),null);
            var missing=ManagedDhtRecord.issue(DhtKeys.ADMIN_HISTORY,a.groupId,a.administratorSecret,bridge,0,
                    basis.version(),Crypto.blake2s(basis.signedBytes()),p.wall.millis(),null);
            var dht=(LanDht)LanControllerHarness.field(p.m.controller,"dht");var cfg=(LanDht.Config)LanControllerHarness.field(dht,"cfg");var store=cfg.management.store();
            assertEquals(DhtWire.StoreStatus.INVALID,store.accept(null,future,false));assertEquals(1,store.pendingCount());
            assertEquals(0,p.m.disk.membershipAttempts);assertEquals(DhtWire.StoreStatus.ACCEPTED,store.accept(null,missing,false));
            assertEquals(bridge.version(),member.state.administrators().version());
            var verifier=new ManagedVerifier(new AdminStateTrust(member.state),p.wall);
            assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judge(future,null).status());
            long before=member.saveSeq;byte[] old=p.m.disk.state.value.clone();p.m.disk.failSave=failure;
            // 直接の受信では一覧を INVALID として受けず、再試行では保留に残す。
            // Direct receipt rejects the list as INVALID; retry keeps it pending.
            if(direct)assertEquals(DhtWire.StoreStatus.INVALID,store.accept(null,future,false));
            else dht.step();
            // 取り消したことを本人の画面の固定文で知らせる（DTAK-31）。
            // Tell the member about the cancellation with the fixed text on the screen (DTAK-31).
            assertEquals(LanController.GRANT_CANCELLED,LanControllerHarness.field(p.m.controller,"message"));
            // 期限切れの所持証明では付与に入らず、保存前に取り消す。保持役は止めない（DTAK-22）。
            // An expired possession proof never enters the grant; cancel before storage without stopping the holder (DTAK-22).
            assertEquals(0,p.m.disk.membershipAttempts);
            assertTrue(dht.active());assertNotNull(p.m.endpoint());assertFalse(member.isAdministrator());
            assertEquals(before,member.saveSeq);assertTrue(Arrays.equals(old,p.m.disk.state.value));
            assertFalse((boolean)LanControllerHarness.field(p.m.controller,"committedNotApplied"));
            assertNull(LanControllerHarness.field(p.m.controller,"outboundAdministration"));
            assertEquals(1,store.pendingCount());
            // 次の step では、同じ一覧を一般メンバーとして保存し、通信を続ける。
            // On the next step, the same list is saved as an ordinary member and communication continues.
            p.m.disk.failSave=false;
            dht.step();
            assertTrue(dht.active());assertNotNull(p.m.endpoint());assertEquals(0,store.pendingCount());
            assertEquals(grant.version(),member.state.administrators().version());
            assertFalse(member.isAdministrator());
            assertEquals(0,p.m.disk.membershipAttempts);
            assertFalse((boolean)LanControllerHarness.field(p.m.controller,"committedNotApplied"));
            // 次の tick の表示に固定文が出る。
            // The fixed text appears on the display at the next tick.
            p.m.tick();assertTrue(p.m.ui.last.text.contains(LanController.GRANT_CANCELLED));
            try(var restored=p.m.disk.load(p.wall)){
                assertFalse(restored.isAdministrator());assertEquals(grant.version(),restored.state.administrators().version());
            }
        }
    }
    @Test public void expiredProofCancelsGrantWithoutStoppingHolderWhenStorageFails()throws Exception{retry(true,false);}
    @Test public void expiredProofCancelsGrantWithoutStoppingHolderWhenStorageIsAvailable()throws Exception{retry(false,false);}
    @Test public void expiredProofCancelsDirectGrantWithoutStoppingHolderWhenStorageFails()throws Exception{retry(true,true);}
    @Test public void expiredProofCancelsDirectGrantWithoutStoppingHolderWhenStorageIsAvailable()throws Exception{retry(false,true);}
    /**
     * 管理者にするの確認を確定し、OFFER_WAIT に入った待ちを返す。
     * <p>
     * Confirm the offer and return the pending value that entered OFFER_WAIT.
     */
    private static Object offerWait(UnknownOnlineTest.Pair p)throws Exception{
        AdministrationButtonsTest.prepare(p);
        Object token=AdministrationButtonsTest.select(p,LanController.ManagementAction.OFFER);
        p.a.controller.confirmManagement(token);p.a.drain();
        Object waiting=LanControllerHarness.field(p.a.controller,"managementPending");assertNotNull(waiting);
        assertEquals("OFFER_WAIT",LanControllerHarness.field(waiting,"step").toString());
        assertTrue((boolean)LanControllerHarness.field(p.a.controller,"managementBusy"));
        return waiting;
    }
    /**
     * 管理者側の今の単調時計の値。
     * <p>
     * The administrator's current monotonic clock value.
     */
    private static long now(UnknownOnlineTest.Pair p)throws Exception{
        return ((java.util.function.LongSupplier)LanControllerHarness.field(LanControllerHarness.field(p.a.controller,"runtime"),"nanos")).getAsLong();
    }
    /**
     * 待ちの起点を、今の単調時計から delta だけ前へずらす（負なら先の時刻にする）。
     * <p>
     * Move the start of the wait delta before the current monotonic clock (to a later time if negative).
     */
    private static void began(UnknownOnlineTest.Pair p,Object waiting,long delta)throws Exception{
        var field=waiting.getClass().getDeclaredField("offerBegan");field.setAccessible(true);field.setLong(waiting,now(p)-delta);
    }
    private static void assertCancelled(UnknownOnlineTest.Pair p)throws Exception{
        assertNull(LanControllerHarness.field(p.a.controller,"managementPending"));
        assertFalse((boolean)LanControllerHarness.field(p.a.controller,"managementBusy"));
        assertFalse(p.a.ui.last.busy);
        assertTrue(p.a.ui.last.text.contains(LanController.OFFER_EXPIRED));
        assertFalse(UnknownOnlineTest.group(p.m).isAdministrator());
    }
    // 期限の境目は核の保留と同じ 600 秒。600 秒−1 は残り、600 秒で切れる。時計が戻ったときも切れる（DTAK-23）。
    // The boundary is the core hold's 600 s: 600 s - 1 stays, 600 s expires, and a clock that went back expires (DTAK-23).
    @Test public void offerDeadlineUsesCorePendingBoundary(){
        long began=1_000L;
        assertFalse(LanController.offerExpired(began,began));
        assertFalse(LanController.offerExpired(began,began+GroupAdministration.PENDING_NANOS-1));
        assertTrue(LanController.offerExpired(began,began+GroupAdministration.PENDING_NANOS));
        assertTrue(LanController.offerExpired(began,began+GroupAdministration.PENDING_NANOS+1));
        assertTrue(LanController.offerExpired(began,began-1));
    }
    // 起点は確定で OFFER を送る直前に記録する。
    // The start is recorded just before the confirmation sends OFFER.
    @Test public void offerWaitRecordsStartBeforeOffer()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            AdministrationButtonsTest.prepare(p);
            Object token=AdministrationButtonsTest.select(p,LanController.ManagementAction.OFFER);
            long before=now(p);
            p.a.controller.confirmManagement(token);p.a.drain();
            Object waiting=LanControllerHarness.field(p.a.controller,"managementPending");assertNotNull(waiting);
            long began=(long)LanControllerHarness.field(waiting,"offerBegan");
            assertTrue(began>=before);assertTrue(began<=now(p));
        }
    }
    // 期限の前は待ちを残す。
    // Before the deadline the wait stays.
    @Test public void offerWaitStaysBeforeDeadline()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            Object waiting=offerWait(p);
            began(p,waiting,GroupAdministration.PENDING_NANOS-60_000_000_000L);p.a.tick();
            assertSame(waiting,LanControllerHarness.field(p.a.controller,"managementPending"));
            assertTrue((boolean)LanControllerHarness.field(p.a.controller,"managementBusy"));
            assertTrue(p.a.ui.last.busy);
            assertFalse(p.a.ui.last.text.contains(LanController.OFFER_EXPIRED));
        }
    }
    // 期限で待ちを取り消し、固定文を出して busy を解く。
    // At the deadline the wait is cancelled, the fixed text is shown and busy is cleared.
    @Test public void offerWaitCancelsAtDeadlineWithFixedText()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            Object waiting=offerWait(p);
            began(p,waiting,GroupAdministration.PENDING_NANOS);p.a.tick();
            assertCancelled(p);
        }
    }
    // 時計が戻ったときも取り消す。
    // A clock that went back also cancels.
    @Test public void offerWaitCancelsWhenClockGoesBack()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            Object waiting=offerWait(p);
            began(p,waiting,-60_000_000_000L);p.a.tick();
            assertCancelled(p);
        }
    }
    // 600 秒より前でも、相手が黙って対象のセッションが切れれば、既存の照合で待ちを取り消し、同じ固定文を出して busy を解く。
    // Even before 600 s, if the peer stays silent and the target session ends, the existing check cancels the wait, shows the same fixed text and clears busy.
    @Test public void offerWaitCancelledBySessionCheckShowsFixedText()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            Object waiting=offerWait(p);
            long began=(long)LanControllerHarness.field(waiting,"offerBegan");
            // 管理者側の時計だけを 10 秒ずつ 200 秒進める。相手は動かさないので、握手のやり直しは終わらず、セッションは切れる。
            // Advance only the administrator's clock by 10 s steps up to 200 s; the peer does not run, so no rehandshake completes and the session ends.
            for(int i=0;i<20&&LanControllerHarness.field(p.a.controller,"managementPending")!=null;i++){p.a.offset.addAndGet(10_000_000_000L);p.a.tick();}
            assertTrue(now(p)-began<GroupAdministration.PENDING_NANOS);
            assertCancelled(p);
        }
    }
    // 期限内に所持証明が届けば付与し、期限切れの文は出さない。
    // A possession proof within the deadline grants, without the expired text.
    @Test public void keyProofWithinDeadlineGrants()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            Object waiting=offerWait(p);
            // until は 1 回ごとに時計を 100 ミリ秒進め、最大で約 160 秒進むため、期限まで半分の余裕を残す。
            // until advances the clock 100 ms per loop, up to about 160 s, so leave half the deadline as margin.
            began(p,waiting,GroupAdministration.PENDING_NANOS/2);
            LanProofRenewalTest.until(()->UnknownOnlineTest.group(p.m).isAdministrator(),p.a,p.m);
            LanProofRenewalTest.until(()->LanControllerHarness.field(p.a.controller,"managementPending")==null,p.a,p.m);
            assertFalse((boolean)LanControllerHarness.field(p.a.controller,"managementBusy"));
            assertFalse(p.a.ui.last.text.contains(LanController.OFFER_EXPIRED));
        }
    }
}
