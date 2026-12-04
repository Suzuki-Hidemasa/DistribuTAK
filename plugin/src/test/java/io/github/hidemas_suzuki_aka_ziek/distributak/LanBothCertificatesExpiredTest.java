// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * DTAK-26 の未決: 現状の限界の記録。管理者とメンバーの両方の証明書が切れた場合に、
 * メンバーが入り直しても、今のコードでは二人の間の通信が戻らないことを確かめる。
 * 入り直しの返事に入るのはメンバー自身の新しい証明書だけで、メンバーが持つ管理者の枠は
 * 期限切れのまま引き継がれる（{@code LanGroup.rejoined}）。メンバーは枠が期限切れなので
 * 握手を始めず（{@code LanController.startPeer}）、管理者も相手の枠が期限切れなので始めない。
 * 案が決まったら、{@link #bothExpiredRejoinDoesNotRestoreCommunication} の期待を反転させる。
 * 比べるため、メンバーの証明書だけが切れた場合は同じ手順・同じ待ち時間で戻ることも確かめる。
 * 案 (1) の材料として、既存の核の口で管理者から握手を始めれば戻ることも確かめる。
 * <p>
 * DTAK-26 open item: a record of the current limitation. When both the administrator's and the
 * member's certificates have expired, communication between the two does not come back with the
 * current code even after the member rejoins. The rejoin reply carries only the member's own new
 * certificate, and the member's slot for the administrator is carried over still expired
 * ({@code LanGroup.rejoined}). The member does not start a handshake because the slot has expired
 * ({@code LanController.startPeer}), and the administrator does not start one because its slot for
 * the member has expired. Once an option is chosen, invert the expectation of
 * {@link #bothExpiredRejoinDoesNotRestoreCommunication}. For comparison, this also checks that
 * communication comes back with the same steps and the same wait when only the member's
 * certificate has expired. As material for option (1), it also checks that communication comes back
 * when the administrator starts a handshake through an existing core entry point.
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

    /**
     * DTAK-26 の未決: 現状の限界の記録。両方が切れた場合は、入り直しのあとも握手が始まらず、通信が戻らない。
     * <p>
     * DTAK-26 open item: a record of the current limitation. When both have expired, no handshake
     * starts even after the rejoin, and communication does not come back.
     */
    @Test public void bothExpiredRejoinDoesNotRestoreCommunication()throws Exception {run(true);}
    /**
     * 比べるための正の対照: メンバーの証明書だけが切れた場合は、同じ手順・同じ待ち時間で通信が戻る。
     * <p>
     * Positive control for comparison: when only the member's certificate has expired, communication
     * comes back with the same steps and the same wait.
     */
    @Test public void memberOnlyExpiredRejoinRestoresCommunicationWithinSameBudget()throws Exception {run(false);}

    /**
     * DTAK-26 の案 (1) の材料（製品の動きではない）: 入り直しのあとで、試験が管理者の口から、メンバーの新しい握手の鍵と番地へ
     * 既存の {@code UdpEndpoint.startDiscoveredIfPermitted} で握手を始めると、新しい暗号も核の新しい口も足さずに通信が戻り、
     * 両方の側が相手の新しい証明書を保存し直すことを確かめる。今の製品のコードはこの呼び出しをしない。
     * 案が決まったら、この試験は製品の動きの試験に置き換えるか消す。
     * <p>
     * Material for DTAK-26 option (1) (not product behaviour): after the rejoin, when the test starts a handshake from
     * the administrator's endpoint to the member's new handshake key and address with the existing
     * {@code UdpEndpoint.startDiscoveredIfPermitted}, communication comes back without any new cryptography or new core
     * entry point, and both sides store the peer's new certificate again. The current product code does not make this call.
     * Once an option is chosen, replace this test with a product behaviour test or remove it.
     */
    @Test public void option1MaterialAdministratorStartAfterRejoinRestoresCommunication()throws Exception {
        var disks=bothExpiredPair();byte[] memberId;byte[] adminId;
        try(var admin=disks[0].load(LanControllerHarness.CLOCK);var member=disks[1].load(LanControllerHarness.CLOCK)){memberId=member.id();adminId=admin.id();}
        try(var admin=new LanControllerHarness(disks[0]);var member=new LanControllerHarness(disks[1])){
            member.beginJoin(admin);
            LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
            byte[] handshake;byte[] issued;
            try(var saved=disks[1].load(LanControllerHarness.CLOCK)){handshake=saved.certificate.field(1);issued=saved.certificate.encode();}
            var address=new java.net.InetSocketAddress(member.link.address,member.disk.port);
            var adminEndpoint=admin.endpoint();var memberEndpoint=member.endpoint();
            assertTrue(adminEndpoint.startDiscoveredIfPermitted(memberId,handshake,address));
            LanControllerHarness.until(()->adminEndpoint.isEstablished(memberId)&&memberEndpoint.isEstablished(adminId),admin,member);
            // 両方の側が、相手の新しい有効な証明書を保存し直す（メンバーの側は DTAK-25 の受ける道）。
            // Both sides store the peer's new valid certificate again (the member side is the DTAK-25 acceptance path).
            LanControllerHarness.until(()->{
                try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
                    return a.peerCertificate.expiresAt()>NOW&&m.peerCertificate.expiresAt()>NOW;
                }
            },admin,member);
            try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
                assertArrayEquals(issued,a.peerCertificate.encode());
                assertArrayEquals(a.certificate.encode(),m.peerCertificate.encode());
            }
        }
    }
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
            try(var saved=disks[0].load(LanControllerHarness.CLOCK)){
                assertTrue(saved.certificate.expiresAt()>NOW);assertArrayEquals(oldMemberCertificate,saved.peerCertificate.encode());
            }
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
            assertNotNull(member.endpoint());
            // 管理者の画面は「接続するを押してください」になるので、利用者が押した場合も含めて確かめる。
            // The administrator's screen asks to press Connect, so this also covers the case where the user presses it.
            admin.controller.connect();admin.drain();

            var adminEndpoint=admin.endpoint();var memberEndpoint=member.endpoint();
            long adminRejectedBefore=adminEndpoint.rejectedPackets(),memberRejectedBefore=memberEndpoint.rejectedPackets();
            boolean established=false;
            for(int round=0;round<ROUNDS&&!established;round++){
                // 壁の時計は止めたまま、単調時計だけを進めて、つなぎ直しと送り直しの機会を作る。
                // Keep the wall clock fixed and advance only the monotonic clock to give reconnection and resends their chance.
                if(round%ADVANCE_EVERY==0){admin.offset.addAndGet(ADVANCE_NANOS);member.offset.addAndGet(ADVANCE_NANOS);}
                admin.tick();member.tick();Thread.sleep(5);
                established=adminEndpoint.isEstablished(memberId)&&memberEndpoint.isEstablished(adminId);
            }
            if(!bothExpired){
                assertTrue("メンバーだけが切れた場合は通信が戻る / communication returns when only the member expired",established);
                return;
            }
            // DTAK-26 の未決: 待ち時間を使い切っても、どちらの側でもセッションができない。
            // DTAK-26 open item: even after the whole wait, neither side has a session.
            assertFalse(adminEndpoint.isEstablished(memberId));assertFalse(memberEndpoint.isEstablished(adminId));
            assertSame(adminEndpoint,admin.endpoint());assertSame(memberEndpoint,member.endpoint());
            // 受けて断った包みは増えていない（断られて止まったのではない）。
            // No rejected packets were added (it did not stop because of a rejection).
            assertEquals(adminRejectedBefore,adminEndpoint.rejectedPackets());
            assertEquals(memberRejectedBefore,memberEndpoint.rejectedPackets());
            // 保存は入り直しのあとのまま: 管理者はメンバーの古い枠を、メンバーは管理者の古い枠を持ち続ける。
            // Storage stays as after the rejoin: the administrator keeps the old slot for the member and the member keeps the old slot for the administrator.
            try(var saved=disks[0].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldMemberCertificate,saved.peerCertificate.encode());}
            try(var saved=disks[1].load(LanControllerHarness.CLOCK)){assertArrayEquals(oldAdminCertificate,saved.peerCertificate.encode());}
            // 画面はどちらも動いたままで、メンバーは「握手中」のまま、入り直しの画面には戻らない（利用者に手がかりが出ない）。
            // Both screens stay running; the member stays at "handshaking" and does not return to the rejoin screen (no hint reaches the user).
            assertTrue(admin.ui.last.running);assertTrue(member.ui.last.running);assertFalse(member.ui.last.rejoin);
            assertTrue(member.ui.last.text.contains("握手中"));
            // メンバーが「接続する」を押しても、管理者の枠が期限切れなので握手は始まらない。
            // Even when the member presses Connect, no handshake starts because the slot for the administrator has expired.
            member.controller.connect();member.drain();
            for(int round=0;round<ROUNDS/ADVANCE_EVERY;round++){
                admin.offset.addAndGet(ADVANCE_NANOS);member.offset.addAndGet(ADVANCE_NANOS);admin.tick();member.tick();Thread.sleep(5);
            }
            assertFalse(adminEndpoint.isEstablished(memberId));assertFalse(memberEndpoint.isEstablished(adminId));
            // メンバー自身の証明書はもう有効なので、2 度目の入り直しは「所属済みです」で断られ、保存も変わらない。
            // The member's own certificate is now valid, so a second rejoin is refused with "所属済みです" and storage does not change.
            byte[] afterRejoin=member.disk.state.value.clone();
            member.controller.join(admin.rejoinInvitation(),member.controller.ticket());member.drain();
            assertTrue(member.ui.last.text.contains("所属済みです"));
            assertSame(memberEndpoint,member.endpoint());assertArrayEquals(afterRejoin,member.disk.state.value);
        }
    }
}
