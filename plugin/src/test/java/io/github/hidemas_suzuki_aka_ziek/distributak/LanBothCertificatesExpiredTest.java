// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import java.net.InetSocketAddress;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * DTAK-26 の案 (1)（04 §4.4）: 管理者とメンバーの両方の証明書が切れた場合に、メンバーが入り直すと、
 * 管理者が入り直しの返事のあとに握手を始めて、二人の間の通信が戻ることを確かめる。
 * 管理者が始めるのは、その入り直しで発行した証明書の握手の鍵と、求めの送り元の番地だけで、
 * 発行から 5 秒後に最初の 1 通目、そのあと 5 秒ごと、発行から 90 秒までにする（核の値と同じ）。
 * 比べるため、メンバーの証明書だけが切れた場合も同じ手順で戻ることを確かめる。
 * 今の限界として、管理者が途中で起動し直した場合と、管理者が保存した番地とメンバーの番地が違う場合は戻らないことも記録する。
 * <p>
 * DTAK-26 option (1) (04 §4.4): when both the administrator's and the member's certificates have expired and the member
 * rejoins, the administrator starts a handshake after the rejoin reply and communication between the two comes back.
 * The administrator starts only to the handshake key of the certificate issued in that rejoin and to the request's source
 * address: the first message 5 seconds after issuance, then every 5 seconds, until 90 seconds after issuance (the core's values).
 * For comparison, this also checks that communication comes back with the same steps when only the member's certificate has expired.
 * As current limitations, it records that communication does not come back when the administrator restarts midway, or when
 * the address the administrator saved differs from the member's address.
 */
public class LanBothCertificatesExpiredTest {
    static final long NOW=LanControllerHarness.CLOCK.millis();
    static final int ROUNDS=600; // 待つ回数の上限 / Upper bound on waiting rounds
    static final int ADVANCE_EVERY=10; // 時計を進める間隔（回） / Rounds between clock advances
    static final long ADVANCE_NANOS=30_000_000_000L; // 1 回に進める単調時計の量（30 秒。合わせて 30 分） / Monotonic clock advance per step (30 seconds; 30 minutes in total)

    /**
     * メンバーの証明書だけが切れた組（{@code LanRejoinBehaviourTest.expiredPair}）に、管理者の証明書の期限切れを足す。
     * 管理者の証明書を発行から 30 日前にし、メンバーが持つ管理者の枠も同じものにする（DTAK-25 の作り方と同じ）。
     * <p>
     * Adds an expired administrator certificate to the pair in which only the member's certificate has
     * expired ({@code LanRejoinBehaviourTest.expiredPair}). The administrator's certificate is issued
     * 30 days ago, and the member's slot for the administrator holds the same one (the same way as DTAK-25).
     */
    static LanControllerHarness.Disk[] bothExpiredPair()throws Exception {
        var pair=LanRejoinBehaviourTest.expiredPair();
        try(var admin=pair[0].load(LanControllerHarness.CLOCK);var member=pair[1].load(LanControllerHarness.CLOCK)){
            admin.certificate=AdminRecords.certificate(admin.groupId,admin.certificate.field(0),admin.certificate.field(1),
                    admin.certificate.field(2),NOW-AdminRecords.CERTIFICATE_LIFETIME_MILLIS,admin.administratorSecret);
            member.peerCertificate=admin.certificate;
            pair[0].save(admin);pair[1].save(member);
        }
        return pair;
    }
    static LanGroup group(LanControllerHarness node)throws Exception{return LanBehaviourWiringTest.group(node);}
    static Object plan(LanControllerHarness node)throws Exception{return LanControllerHarness.field(node.controller,"rejoinStart");}
    static byte[][] ids(LanControllerHarness.Disk[] disks)throws Exception {
        try(var admin=disks[0].load(LanControllerHarness.CLOCK);var member=disks[1].load(LanControllerHarness.CLOCK)){
            return new byte[][]{admin.id(),member.id()};
        }
    }
    /**
     * 両方の側が、相手の新しい有効な証明書を保存し直したことを確かめる（メンバーの側は DTAK-25 の受ける道）。
     * <p>
     * Checks that both sides stored the peer's new valid certificate again (the member side is the DTAK-25 acceptance path).
     */
    static void bothSavedNewCertificates(LanControllerHarness.Disk[] disks,LanControllerHarness admin,LanControllerHarness member)throws Exception {
        LanControllerHarness.until(()->{
            try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
                return a.peerCertificate.expiresAt()>NOW&&m.peerCertificate.expiresAt()>NOW;
            }
        },admin,member);
        try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
            assertArrayEquals(m.certificate.encode(),a.peerCertificate.encode());
            assertArrayEquals(a.certificate.encode(),m.peerCertificate.encode());
        }
    }
    /**
     * 単調時計を進めながら待ち、どちらの側でもセッションができないことを確かめる（90 秒の予定を使い切る）。
     * <p>
     * Waits while advancing the monotonic clock and checks that neither side gets a session (using up the 90-second plan).
     */
    static void neverEstablished(LanControllerHarness admin,LanControllerHarness member,byte[] adminId,byte[] memberId)throws Exception {
        var adminEndpoint=admin.endpoint();var memberEndpoint=member.endpoint();
        for(int round=0;round<ROUNDS/ADVANCE_EVERY;round++){
            admin.offset.addAndGet(SessionManager.RETRY_NANOS);member.offset.addAndGet(SessionManager.RETRY_NANOS);
            for(int i=0;i<3;i++){admin.tick();member.tick();Thread.sleep(5);}
            assertFalse(adminEndpoint.isEstablished(memberId));assertFalse(memberEndpoint.isEstablished(adminId));
        }
        // 90 秒を過ぎたので、予定は消えている。
        // 90 seconds have passed, so the plan is gone.
        assertNull(plan(admin));
    }

    /**
     * DTAK-26 の案 (1): 両方が切れた場合も、入り直しのあとに管理者が握手を始めて通信が戻る。
     * <p>
     * DTAK-26 option (1): even when both have expired, the administrator starts a handshake after the rejoin and communication comes back.
     */
    @Test public void bothExpiredRejoinRestoresCommunication()throws Exception {run(true);}
    /**
     * 比べるための正の対照: メンバーの証明書だけが切れた場合も、同じ手順で通信が戻る。
     * <p>
     * Positive control for comparison: when only the member's certificate has expired, communication also comes back with the same steps.
     */
    @Test public void memberOnlyExpiredRejoinRestoresCommunicationWithinSameBudget()throws Exception {run(false);}

    private void run(boolean bothExpired)throws Exception {
        var disks=bothExpired?bothExpiredPair():LanRejoinBehaviourTest.expiredPair();
        byte[] memberId,adminId,oldAdminCertificate,oldMemberCertificate;
        try(var admin=disks[0].load(LanControllerHarness.CLOCK);var member=disks[1].load(LanControllerHarness.CLOCK)){
            memberId=member.id();adminId=admin.id();
            oldAdminCertificate=member.peerCertificate.encode();oldMemberCertificate=admin.peerCertificate.encode();
            // 前提: メンバー自身の証明書と管理者が持つメンバーの枠は切れている。管理者の枠は、両方の場合だけ切れている。
            // Precondition: the member's own certificate and the administrator's slot for it have expired; the member's slot for the administrator has expired only in the both-expired case.
            assertTrue(member.certificate.expiresAt()<=NOW);assertTrue(admin.peerCertificate.expiresAt()<=NOW);
            assertEquals(bothExpired,member.peerCertificate.expiresAt()<=NOW);
            assertEquals(bothExpired,admin.certificate.expiresAt()<=NOW);
        }
        try(var admin=new LanControllerHarness(disks[0]);var member=new LanControllerHarness(disks[1])){
            // 管理者は起動のときに自分の証明書を自己更新して口を開く。保存したメンバーの枠は期限切れのまま。
            // The administrator renews its own certificate at start-up and opens its endpoint; the stored slot for the member stays expired.
            assertNotNull(admin.endpoint());
            assertTrue(group(admin).certificate.expiresAt()>NOW);
            assertArrayEquals(oldMemberCertificate,group(admin).peerCertificate.encode());
            // メンバーは入り直しの画面になっている。
            // The member shows the rejoin screen.
            assertTrue(member.ui.last.rejoin);assertFalse(member.ui.last.running);

            member.beginJoin(admin);
            LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
            // 入り直しそのものは成功している: 新しい有効な証明書を保存し、管理者の枠は前のバイト列のまま。
            // The rejoin itself succeeded: a new valid certificate is saved, and the slot for the administrator keeps its previous bytes.
            try(var saved=disks[1].load(LanControllerHarness.CLOCK)){
                assertArrayEquals(memberId,saved.id());
                assertTrue(saved.certificate.expiresAt()>NOW);
                assertArrayEquals(oldAdminCertificate,saved.peerCertificate.encode());
            }
            // 返事の時点では、管理者はメンバーの保存した枠を書き換えない（2026-11-14 の決定）。
            // At reply time the administrator does not rewrite the member's saved slot (the 2026-11-14 decision).
            try(var saved=disks[0].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldMemberCertificate,saved.peerCertificate.encode());}
            assertNotNull(member.endpoint());
            // 管理者の画面は「接続するを押してください」になるので、利用者が押した場合も含めて確かめる。
            // The administrator's screen asks to press Connect, so this also covers the case where the user presses it.
            admin.controller.connect();admin.drain();

            var adminEndpoint=admin.endpoint();var memberEndpoint=member.endpoint();
            if(bothExpired){
                // 返事のあとに予定ができているが、5 秒たつまでは送らない。
                // A plan exists after the reply, but nothing is sent until 5 seconds have passed.
                assertNotNull(plan(admin));assertFalse(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
                assertFalse(adminEndpoint.isEstablished(memberId));
                admin.offset.addAndGet(SessionManager.RETRY_NANOS);member.offset.addAndGet(SessionManager.RETRY_NANOS);
                LanControllerHarness.until(()->adminEndpoint.isEstablished(memberId)&&memberEndpoint.isEstablished(adminId),admin,member);
                assertTrue(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
            }else{
                boolean established=false;
                for(int round=0;round<ROUNDS&&!established;round++){
                    // 壁の時計は止めたまま、単調時計だけを進めて、つなぎ直しと送り直しの機会を作る。
                    // Keep the wall clock fixed and advance only the monotonic clock to give reconnection and resends their chance.
                    if(round%ADVANCE_EVERY==0){admin.offset.addAndGet(ADVANCE_NANOS);member.offset.addAndGet(ADVANCE_NANOS);}
                    admin.tick();member.tick();Thread.sleep(5);
                    established=adminEndpoint.isEstablished(memberId)&&memberEndpoint.isEstablished(adminId);
                }
                assertTrue("メンバーだけが切れた場合は通信が戻る / communication returns when only the member expired",established);
            }
            // セッションができたら予定は消える。口は作り直していない。
            // Once a session exists the plan is gone. The endpoints were not recreated.
            admin.tick();assertNull(plan(admin));
            assertSame(adminEndpoint,admin.endpoint());assertSame(memberEndpoint,member.endpoint());
            bothSavedNewCertificates(disks,admin,member);
            assertTrue(admin.ui.last.running);assertTrue(member.ui.last.running);assertFalse(member.ui.last.rejoin);
        }
    }

    /**
     * メンバーが新しい口を開けるのが遅れても、管理者は 5 秒ごとに送り直し、開いたあとの送り直しで通信が戻る。
     * 入り直しの保存のあとで口を開けなかったメンバーが、あとで「接続する」を押す場合で確かめる。
     * <p>
     * Even when the member opens its new endpoint late, the administrator resends every 5 seconds and a resend after the
     * opening restores communication. This uses a member that could not open its endpoint after saving the rejoin and later presses Connect.
     */
    @Test public void administratorResendsUntilMemberOpensLate()throws Exception {
        var disks=bothExpiredPair();byte[][] id=ids(disks);byte[] adminId=id[0],memberId=id[1];
        try(var admin=new LanControllerHarness(disks[0]);var member=new LanControllerHarness(disks[1])){
            member.disk.afterStage=()->member.link.failOpens=1;
            member.beginJoin(admin);
            LanControllerHarness.until(()->!member.ui.last.busy&&admin.logs.contains("LAN_MEMBER_ISSUED"),admin,member);
            // 入り直しは保存されたが、メンバーの口は開いていない。
            // The rejoin was saved, but the member's endpoint is not open.
            assertFalse(member.ui.last.running);assertNull(member.endpoint());
            assertTrue(member.ui.last.text.contains("待ち受けを開けません。ポートを確かめてください"));
            assertNotNull(plan(admin));
            // 最初の 1 通目は、まだ誰も受けていない番地へ出て、失われる。
            // The first message goes to an address nobody is listening on yet and is lost.
            admin.offset.addAndGet(SessionManager.RETRY_NANOS);admin.tick();
            assertTrue(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
            for(int i=0;i<5;i++){admin.tick();Thread.sleep(5);}
            assertFalse(admin.endpoint().isEstablished(memberId));assertNotNull(plan(admin));
            // メンバーが「接続する」を押して口を開く。管理者の枠が期限切れなので、メンバーからは始めない。
            // The member presses Connect and opens its endpoint. Its slot for the administrator has expired, so the member does not start.
            member.controller.connect();member.drain();
            assertTrue(member.ui.last.running);assertNotNull(member.endpoint());
            // 次の送り直しで通信が戻る。
            // The next resend restores communication.
            admin.offset.addAndGet(SessionManager.RETRY_NANOS);member.offset.addAndGet(SessionManager.RETRY_NANOS);
            LanControllerHarness.until(()->admin.endpoint().isEstablished(memberId)&&member.endpoint().isEstablished(adminId),admin,member);
            bothSavedNewCertificates(disks,admin,member);
        }
    }

    /**
     * 今の限界の記録: 管理者が最初の 1 通目より前に起動し直すと、予定はメモリにしかないので消え、通信は戻らない。
     * 保存した枠は両方とも古いまま（救うには、消去して入り直す。04 §4.4）。
     * <p>
     * A record of the current limitation: when the administrator restarts before the first message, the plan lives only in
     * memory and is lost, and communication does not come back. Both saved slots stay old (the rescue is to erase and join again; 04 §4.4).
     */
    @Test public void administratorRestartBeforeStartCannotRescue()throws Exception {
        var disks=bothExpiredPair();byte[][] id=ids(disks);byte[] adminId=id[0],memberId=id[1];
        byte[] oldMemberCertificate,oldAdminCertificate;
        try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
            oldMemberCertificate=a.peerCertificate.encode();oldAdminCertificate=m.peerCertificate.encode();
        }
        try(var member=new LanControllerHarness(disks[1])){
            try(var admin=new LanControllerHarness(disks[0])){
                member.beginJoin(admin);
                LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
                assertNotNull(plan(admin));assertFalse(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
            }
            try(var admin=new LanControllerHarness(disks[0])){
                // 起動し直した管理者は予定を持たず、メンバーの枠は期限切れのまま。
                // The restarted administrator has no plan, and its slot for the member is still expired.
                assertNull(plan(admin));
                try(var saved=disks[0].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldMemberCertificate,saved.peerCertificate.encode());}
                admin.controller.connect();admin.drain();member.controller.connect();member.drain();
                neverEstablished(admin,member,adminId,memberId);
                assertFalse(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
                // メンバーは「握手中」のまま黙る（画面の手がかりは今は出ない）。
                // The member stays silent at "handshaking" (no hint reaches the screen today).
                assertTrue(member.ui.last.running);assertFalse(member.ui.last.rejoin);assertTrue(member.ui.last.text.contains("握手中"));
                try(var saved=disks[0].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldMemberCertificate,saved.peerCertificate.encode());}
                try(var saved=disks[1].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldAdminCertificate,saved.peerCertificate.encode());}
            }
        }
    }

    /**
     * 今の限界の記録: 管理者が保存したメンバーの番地と、入り直しの求めの送り元の番地が違うと、核は
     * 「宛先が前と違う」として 1 通目を出さず、通信は戻らない（返事の時点で番地を書き換えない）。
     * <p>
     * A record of the current limitation: when the member address the administrator saved differs from the source address
     * of the rejoin request, the core refuses to send the first message as "a different destination than before", and
     * communication does not come back (the address is not rewritten at reply time).
     */
    @Test public void changedMemberAddressIsNotStarted()throws Exception {
        var disks=bothExpiredPair();byte[][] id=ids(disks);byte[] adminId=id[0],memberId=id[1];
        try(var a=disks[0].load(LanControllerHarness.CLOCK)){
            a.peerAddress=new InetSocketAddress(a.peerAddress.getAddress(),LanControllerHarness.freePort());disks[0].save(a);
        }
        try(var admin=new LanControllerHarness(disks[0]);var member=new LanControllerHarness(disks[1])){
            member.beginJoin(admin);
            LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
            assertNotNull(plan(admin));
            admin.controller.connect();admin.drain();
            neverEstablished(admin,member,adminId,memberId);
            // 記録は「試みた」印で、核が送らなかった場合も出る。
            // The log marks an attempt and appears even when the core did not send.
            assertTrue(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
        }
    }

    /**
     * 管理者が動き続け、口を開けたままメンバーの枠が切れた場合（常時動かす管理者での「両方切れ」の代表の形）。
     * 口を開けた時点で枠が有効なので、核の表に相手が入り、切れたあとも invalid で残る。入り直しの招待を出すときに
     * 口を作り直して表から外すので、管理者から始める握手で通信が戻る（04 §4.4）。
     * <p>
     * The administrator keeps running and the member's slot expires while the endpoint stays open (the typical
     * "both expired" shape with an always-on administrator). The slot was valid when the endpoint opened, so the peer
     * entered the core table and stays there as invalid after expiry. Showing the rejoin invitation recreates the endpoint
     * and drops it from the table, so the administrator-started handshake restores communication (04 §4.4).
     */
    @Test public void administratorRunningSinceBeforeExpiryRestoresCommunication()throws Exception {
        var disks=bothExpiredPair();byte[][] id=ids(disks);byte[] adminId=id[0],memberId=id[1];
        var time=new LanAdministratorCertificateTest.Time();
        try(var admin=new LanControllerHarness(disks[0],CotPort.NONE,time)){
            // 口を開けた時点では枠が有効なので、相手は核の表に入る。
            // The slot is valid when the endpoint opens, so the peer enters the core table.
            var before=LanAdministratorCertificateTest.sessions(admin);
            assertNotNull(before.peerCertificate(memberId));
            // 時計を進めて枠を切らす。相手は invalid のまま表に残る。
            // Advance the clock to expire the slot. The peer stays in the table as invalid.
            time.millis=NOW;before.refresh();
            assertNull(before.peerCertificate(memberId));
            assertEquals(1,peers(before).size());
            try(var member=new LanControllerHarness(disks[1])){
                assertTrue(member.ui.last.rejoin);
                member.beginJoin(admin);
                LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
                // 招待を出すときに口を作り直したので、新しい口の表に期限切れの相手はいない。
                // The endpoint was recreated when the invitation was shown, so the new table has no expired peer.
                assertNotSame(before,LanAdministratorCertificateTest.sessions(admin));
                assertTrue(peers(LanAdministratorCertificateTest.sessions(admin)).isEmpty());
                assertNotNull(plan(admin));
                admin.offset.addAndGet(SessionManager.RETRY_NANOS);member.offset.addAndGet(SessionManager.RETRY_NANOS);
                LanControllerHarness.until(()->admin.endpoint().isEstablished(memberId)&&member.endpoint().isEstablished(adminId),admin,member);
                assertTrue(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
                bothSavedNewCertificates(disks,admin,member);
            }
        }
    }
    static java.util.Map<?,?> peers(SessionManager sessions)throws Exception{return (java.util.Map<?,?>)LanControllerHarness.field(sessions,"peers");}

    /**
     * 核が断る（{@link SecurityException}）と予定が止まることの結合の試験。招待を出したときは枠が有効だった（口を作り直さない）が、
     * 返事までに切れて表に invalid で残った場合で確かめる。今の限界の記録でもある（04 §4.4）。
     * <p>
     * An integration test that the plan stops when the core refuses ({@link SecurityException}). It uses the case where the
     * slot was still valid when the invitation was shown (the endpoint is not recreated) but expired before the reply and
     * stayed in the table as invalid. This also records a current limitation (04 §4.4).
     */
    @Test public void coreRefusalStopsPlan()throws Exception {
        var disks=bothExpiredPair();byte[][] id=ids(disks);byte[] memberId=id[1];
        var time=new LanAdministratorCertificateTest.Time();
        try(var admin=new LanControllerHarness(disks[0],CotPort.NONE,time)){
            var endpoint=admin.endpoint();
            assertNotNull(LanAdministratorCertificateTest.sessions(admin).peerCertificate(memberId));
            // 枠が有効な間に「相手を入り直させる」で招待を出す。口は作り直さない。
            // Show the invitation with "make the peer rejoin" while the slot is valid. The endpoint is not recreated.
            var invitation=admin.rejoinInvitation();
            assertSame(endpoint,admin.endpoint());
            time.millis=NOW;
            try(var member=new LanControllerHarness(disks[1])){
                member.controller.join(invitation,member.controller.ticket());member.drain();
                LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
                assertNotNull(plan(admin));
                // 最初の試みで核が断り、予定はすぐ消える。
                // The core refuses the first attempt, and the plan is gone at once.
                admin.offset.addAndGet(SessionManager.RETRY_NANOS);admin.tick();
                assertTrue(admin.logs.contains("LAN_REJOIN_ADMIN_START"));
                assertNull(plan(admin));
                assertFalse(admin.endpoint().isEstablished(memberId));
            }
        }
    }

    /**
     * 新しく入るメンバーには、管理者から始める予定を作らない（今までどおりメンバーから始める）。
     * <p>
     * No administrator start is planned for a newly joining member (the member starts as before).
     */
    @Test public void newMemberJoinDoesNotPlanAdministratorStart()throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()){
            admin.create();member.beginJoin(admin);
            LanControllerHarness.until(()->member.ui.last.member&&admin.logs.contains("LAN_MEMBER_ISSUED"),admin,member);
            assertNull(plan(admin));
        }
    }
}
