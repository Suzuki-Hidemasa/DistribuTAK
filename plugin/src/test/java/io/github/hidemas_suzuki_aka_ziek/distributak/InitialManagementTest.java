// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class InitialManagementTest {
    private static LanGroup group(LanControllerHarness h)throws Exception {
        return (LanGroup)LanControllerHarness.field(h.controller,"group");
    }
    private static void join(LanControllerHarness admin,LanControllerHarness member)throws Exception {
        admin.disk.enableSix();member.disk.enableSix();admin.create();member.beginJoin(admin);
        LanControllerHarness.until(()->member.ui.last.member&&!member.ui.last.busy
                &&admin.logs.contains("LAN_MEMBER_ISSUED"),admin,member);
    }
    /**
     * 止まっている間（stuck が true の間）だけ、advanced の仮の時計を 1 秒ずつ進めながら check を待つ。
     * メンバーは最初の握手のすぐあとに管理者の証明書を保存する（savePeer）。保存中（PERSISTING）は、
     * 候補のセッションへの DATA（管理者の鍵の確認の空の DATA や DHT の探りの PING）を設計どおり捨てる（04 §4.5）。
     * 捨てられると、メンバーは 5 秒ごとの 2 通目の再送で、管理者の DHT は 60 秒後の探り直しで回復する。
     * 実時間 5 秒の待ちでは、負荷が高いとこの再送に間に合わない（DTAK-32）。止まっていない間は時計を進めない。
     * <p>
     * Waits for check while advancing advanced's fake clock by one second only while stuck is true.
     * The member saves the administrator's certificate (savePeer) right after the first handshake. While saving (PERSISTING),
     * DATA for the candidate session (the administrator's empty key-confirmation DATA and the DHT probe PING) is dropped by design (04 §4.5).
     * After such a drop, the member recovers by resending the second message every 5 seconds, and the administrator's DHT by probing again after 60 seconds.
     * Under heavy load, a 5-second real-time wait can miss these resends (DTAK-32). The clock is not advanced while not stuck.
     */
    private static void untilRetried(String branch,LanControllerHarness.Check check,LanControllerHarness.Check stuck,
            LanControllerHarness advanced,LanControllerHarness admin,LanControllerHarness member)throws Exception {
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(15);
        while(!check.ok()) {
            if(stuck.ok())advanced.offset.addAndGet(1_000_000_000L);
            admin.tick();member.tick();
            if(System.nanoTime()>end)throw new AssertionError(LanControllerHarness.diagnostics(branch,admin,member));
            Thread.sleep(5);
        }
        admin.drain();member.drain();
    }
    private static void connect(LanControllerHarness admin,LanControllerHarness member)throws Exception {
        admin.controller.connect();admin.drain();
        // 管理者だけが確立し、メンバーが握手中のままなら、メンバーの 2 通目の再送まで時計を進める。
        // If only the administrator is established and the member is still handshaking, advance the clock to the member's resend of the second message.
        untilRetried("connect",()->member.endpoint().isEstablished(group(admin).id())
                &&admin.endpoint().isEstablished(group(member).id()),
                ()->admin.endpoint().isEstablished(group(member).id())&&!member.endpoint().isEstablished(group(admin).id()),
                member,admin,member);
    }
    // DHT 側の準備（YES と今のセッション）が整っているか。 / Whether the DHT-side readiness (YES and a current session) holds.
    private static boolean dhtReady(LanControllerHarness admin,LanControllerHarness member)throws Exception {
        var dht=(LanDht)LanControllerHarness.field(admin.controller,"dht");var id=new DhtId(group(member).id());
        var peers=dht.dispatcherForTest().peers();
        return peers.isYes(id)&&peers.sessionOf(id)!=null;
    }
    // 管理者から見たメンバーの DHT の状態。 / The member's DHT state as seen by the administrator.
    private static DhtPeers.State dhtState(LanControllerHarness admin,LanControllerHarness member)throws Exception {
        var dht=(LanDht)LanControllerHarness.field(admin.controller,"dht");
        return dht.dispatcherForTest().peers().state(new DhtId(group(member).id()));
    }
    // 公開が false だった理由の手がかり。識別子は出さない。 / Clues for why the publish returned false; no identifiers are shown.
    private static String dhtDiagnostics(LanControllerHarness admin,LanControllerHarness member)throws Exception {
        var dht=(LanDht)LanControllerHarness.field(admin.controller,"dht");var id=new DhtId(group(member).id());
        var peers=dht.dispatcherForTest().peers();
        return "publishManaged=false active="+dht.active()+" state="+peers.state(id)+" session="+(peers.sessionOf(id)!=null)
                +" probesSent="+peers.probesSent()+" established="+admin.endpoint().isEstablished(group(member).id());
    }
    @Test public void initialJoinCreatesSharedComponentsWithoutStartingFirstOrDuplicatingSync()throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()){
            join(admin,member);
            for(String field:List.of("persistence","managementClock","recovery","roster","managedSessions"))
                assertNotNull(field,LanControllerHarness.field(member.controller,field));
            assertEquals(2,member.link.opens);assertEquals(1,member.disk.spillOpens);
            var endpoint=member.endpoint();var sync=LanControllerHarness.field(member.controller,"sync");
            for(int i=0;i<4;i++)member.tick();
            assertSame(endpoint,member.endpoint());assertSame(sync,LanControllerHarness.field(member.controller,"sync"));
            assertFalse(member.endpoint().isEstablished(group(admin).id()));
            assertFalse(((SessionManager)LanControllerHarness.field(member.controller,"managedSessions")).isHandshaking(group(admin).id()));
        }
    }
    @Test public void initialJoinReceivesRevocationPagesAndPersistsBeforeCompletion()throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()){
            join(admin,member);assertNotNull(LanControllerHarness.field(member.controller,"recovery"));connect(admin,member);
            var a=group(admin);var body=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,a.groupId,1,
                    LanControllerHarness.CLOCK.millis(),List.of(Crypto.blake2s(new byte[]{1})),a.administratorSecret);
            for(var page:ManagementPage.split(ManagementPage.Kind.REVOCATION,new byte[16],a.groupId,body.encode(),1))
                assertTrue(admin.endpoint().sendIfSession(group(member).id(),admin.endpoint().sessionId(group(member).id()),page.envelope()));
            LanControllerHarness.until(()->group(member).state.revocations().version()==1,admin,member);
            try(var loaded=member.disk.load(LanControllerHarness.CLOCK)){
                assertArrayEquals(body.encode(),loaded.state.revocations().encode());assertFalse(loaded.storageBlocked);
            }
        }
    }
    @Test public void initialJoinManagementDhtDeliveryPersistsAndFirstUpdatesRoster()throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()){
            join(admin,member);
            var initial=(LanDht)LanControllerHarness.field(member.controller,"dht");
            assertNotNull(((LanDht.Config)LanControllerHarness.field(initial,"cfg")).management);connect(admin,member);
            LanControllerHarness.until(()->group(admin).management.roster.size()>=2,admin,member);
            var a=group(admin);var body=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,a.groupId,1,
                    LanControllerHarness.CLOCK.millis(),List.of(Crypto.blake2s(new byte[]{2})),a.administratorSecret);
            var admins=a.state.administrators();
            var record=ManagedDhtRecord.issue(DhtKeys.LATEST_REVOCATIONS,a.groupId,a.administratorSecret,body,1,
                    admins.version(),Crypto.blake2s(admins.signedBytes()),LanControllerHarness.CLOCK.millis(),null);
            var statuses=new ArrayList<DhtWire.StoreStatus>();
            var dht=(LanDht)LanControllerHarness.field(admin.controller,"dht");
            // 端末どうしの接続とロスターだけでは、DHT 側の探り（PING/PONG）が終わっていない。
            // 公開の前に、その準備を待つ。
            // Connection and roster alone do not mean the DHT-side probe (PING/PONG) has finished.
            // Wait for that readiness before publishing.
            // 最初の探りがメンバーの保存中に捨てられて NO になったら、管理者の時計を次の探りまで進める。
            // If the first probe was dropped during the member's save and ended as NO, advance the administrator's clock to the next probe.
            untilRetried("DHT readiness",()->dhtReady(admin,member),()->dhtState(admin,member)==DhtPeers.State.NO,admin,admin,member);
            var destination=new Contact(new DhtId(group(member).id()));
            assertTrue(dhtDiagnostics(admin,member),dht.publishManaged(destination,record.encode(),statuses::add));
            LanControllerHarness.until(()->!statuses.isEmpty(),admin,member);
            assertEquals(List.of(DhtWire.StoreStatus.ACCEPTED),statuses);
            try(var loaded=member.disk.load(LanControllerHarness.CLOCK)){
                assertArrayEquals(body.encode(),loaded.state.revocations().encode());
            }
            try(var loaded=admin.disk.load(LanControllerHarness.CLOCK)){assertTrue(loaded.management.roster.size()>=2);}
        }
    }
}
