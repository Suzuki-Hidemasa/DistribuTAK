// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.*;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 保存する一覧に、保存した相手の証明書の署名者が居なくなるとき、その相手を同じ保存で捨てる（04 §4.5・§8.1。2026-12-05 の利用者の決定）。
 * 受ける側（メンバー・管理者）の保存の道で確かめる。ほかの検査の失敗では捨てない。
 * <p>
 * When the list being saved no longer holds the signer of the saved peer's certificate, the peer is dropped in the same save (04 §4.5 and §8.1, the user's decision of 2026-12-05).
 * Checked on the receiving side's save path (member and administrator). Other check failures do not drop it.
 */
public class RemovedSignerPeerTest {
    static final java.net.InetSocketAddress ADDRESS=new java.net.InetSocketAddress("192.0.2.10",54322);
    // B の署名で、指定の身元の証明書を作る。
    // Builds a certificate for the given identity signed by B.
    static AdminRecords.Record signedBy(LanGroup group,byte[] identitySecret,byte[] handshakeSecret,long issued,byte[] administratorSecret){
        byte[] handshake=Crypto.x25519Public(handshakeSecret);
        return AdminRecords.certificate(group.groupId,Crypto.ed25519Public(identitySecret),handshake,
                SignaturePurpose.identityProof(identitySecret,group.groupId,handshake),issued,administratorSecret);
    }
    // A を外し、B だけを残す次の版（B の署名）。
    // The next version that removes A and keeps only B (signed by B).
    static AdminRecords.Record withoutA(RosterExchangeTest.Pair p){
        var current=p.a.state.administrators();
        return AdminRecords.administrators(p.a.groupId,current.version()+1,StorageGroupTest.NOW,
                List.of(current.binding(Crypto.ed25519Public(p.b.administratorSecret))),p.b.administratorSecret);
    }
    // 一覧を変えずに版だけを進めた次の版（B の署名。A は残る）。
    // The next version that only advances the version (signed by B; A stays).
    static AdminRecords.Record keepingA(RosterExchangeTest.Pair p){
        var current=p.a.state.administrators();
        return AdminRecords.administrators(p.a.groupId,current.version()+1,StorageGroupTest.NOW,current.bindings(),p.b.administratorSecret);
    }
    static CorePersistenceCoordinator coordinator(RosterExchangeTest.Pair p,LanGroup group){
        var sessions=group.sessions(p.wall,()->0);
        return new CorePersistenceCoordinator(group.state,sessions,new RevocationUnion(group.groupId,new AdminStateTrust(group.state)),p.wall,p.deadlines);
    }
    /**
     * 一般のメンバー: 自分の証明書は B の署名、保存した相手（元の端末）の証明書は A の署名。
     * <p>
     * An ordinary member: its own certificate is signed by B, and the saved peer (the original device) is signed by A.
     */
    static LanGroup member(RosterExchangeTest.Pair p,LanControllerHarness.Disk disk)throws Exception{
        var member=LanGroup.decode(p.a.encode(),p.wall,true);
        try{
            member.identitySecret=StoredUpdatesTest.key(130);member.handshakeSecret=StoredUpdatesTest.key(131);
            Crypto.wipe(member.administratorSecret);member.administratorSecret=new byte[0];
            member.certificate=signedBy(member,member.identitySecret,member.handshakeSecret,StorageGroupTest.NOW,p.b.administratorSecret);
            member.peerCertificate=p.a.certificate;member.peerAddress=ADDRESS;
            disk.enableSix();disk.save(member);return member;
        }catch(Exception|AssertionError failure){member.close();throw failure;}
    }
    @Test public void receivingMemberDropsPeerSignedByTheRemovedKeyAndSavesTheList()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54323);
            try(var member=member(p,disk)){
                long version=member.state.administrators().version();
                assertTrue(coordinator(p,member).receiveAdministrators(withoutA(p),disk.persistenceHooks(member)));
                assertEquals(version+1,member.state.administrators().version());
                assertNull(member.peerCertificate);assertNull(member.peerAddress);
                try(var loaded=disk.load(p.wall)){
                    assertEquals(version+1,loaded.state.administrators().version());
                    assertNull(loaded.peerCertificate);assertFalse(loaded.storageBlocked);assertFalse(loaded.revokedPeerForgotten);
                }
            }
        }
    }
    /**
     * 受ける側の管理者（B）: 保存した相手（A の署名）と、B が出し直した更新待ち（B の署名）を持つ。
     * <p>
     * A receiving administrator (B): holds the saved peer (signed by A) and the pending renewal B reissued (signed by B).
     */
    static LanGroup administrator(RosterExchangeTest.Pair p,LanControllerHarness.Disk disk)throws Exception{return administrator(p,disk,false);}
    /**
     * delivery なら、更新待ちを配送の形（{@code publishDelivery} が保存する形。先頭が 0）で持つ。
     * <p>
     * With delivery, the pending renewal is held in the delivery form (the form {@code publishDelivery} saves; first byte 0).
     */
    static LanGroup administrator(RosterExchangeTest.Pair p,LanControllerHarness.Disk disk,boolean delivery)throws Exception{
        // Pair の b は別の保存先の管理状態を持つので、版 5 の形から読み直した写しを使う。
        // The Pair's b carries management state of another storage, so a copy re-read from the version-5 form is used.
        var b=LanGroup.decode(p.b.encode(),p.wall,true);
        try{
            b.certificate=signedBy(b,b.identitySecret,b.handshakeSecret,StorageGroupTest.NOW+1,b.administratorSecret);
            b.peerCertificate=p.a.certificate;b.peerAddress=ADDRESS;
            var renewal=signedBy(b,p.a.identitySecret,p.a.handshakeSecret,p.a.certificate.issuedAt()+1,b.administratorSecret);
            byte[] pending=delivery?RenewalMessage.delivery(RenewalMessage.request(b.peerCertificate,new byte[16],Crypto.ed25519Public(b.administratorSecret),
                    RenewalMessage.Reason.AUTO_RENEWAL,null),renewal.encode()).pendingValue():renewal.encode();
            b.rememberRenewal(p.a.id(),pending);
            disk.enableSix();disk.save(b);return b;
        }catch(Exception|AssertionError failure){b.close();throw failure;}
    }
    /**
     * 自分が出した更新待ちを持つ管理者（04 §4.5）: 枠を替える前に N+2（A を外す一覧）が届く。
     * 更新待ちは候補の一覧の管理者（B）の署名で検査を通るので、捨てずにそれに差し替えて保存する（2026-12-05 の利用者の決定）。更新待ちは消える。
     * <p>
     * An administrator holding a pending renewal it issued itself (04 §4.5): N+2 (the list without A) arrives before its slot is switched.
     * The pending renewal passes the check under an administrator of the candidate list (B), so the peer is replaced with it instead of being dropped (the user's decision of 2026-12-05). The pending renewal is gone.
     */
    @Test public void receivingAdministratorReplacesThePeerWithAValidPendingRenewal()throws Exception{replaces(54324,false);}
    /**
     * 同じことを、配送の形の更新待ちで確かめる。
     * <p>
     * The same, with a pending renewal in the delivery form.
     */
    @Test public void receivingAdministratorReplacesThePeerWithADeliveryFormPendingRenewal()throws Exception{replaces(54330,true);}
    static void replaces(int port,boolean delivery)throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(port);
            try(var b=administrator(p,disk,delivery)){
                byte[] peer=p.a.id();var renewal=AdminRecords.decode(LanGroup.renewalCertificate(b.pendingRenewal(peer)));
                long version=b.state.administrators().version();
                assertTrue(coordinator(p,b).receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertEquals(version+1,b.state.administrators().version());
                assertNotNull(b.peerCertificate);assertArrayEquals(renewal.encode(),b.peerCertificate.encode());assertEquals(ADDRESS,b.peerAddress);
                assertNull(b.pendingRenewal(peer));assertFalse(b.signerRemovedPeerForgotten);assertTrue(b.signerRemovedPeerReplaced);
                try(var loaded=disk.load(p.wall)){
                    assertNotNull("peer",loaded.peerCertificate);assertArrayEquals(renewal.encode(),loaded.peerCertificate.encode());
                    assertNull("renewal",loaded.pendingRenewal(peer));assertFalse("blocked",loaded.storageBlocked);
                    assertTrue("administrator",loaded.isAdministrator());
                }
            }
        }
    }
    /**
     * 更新待ちが検査を通らない（ここでは A の失効）ときは、今までどおり捨て、その更新待ちも消す。検査は緩めない。
     * <p>
     * When the pending renewal fails the check (here A is revoked), the peer is dropped as before together with that pending renewal. The check is not relaxed.
     */
    @Test public void receivingAdministratorDropsThePeerWhenThePendingRenewalFailsTheCheck()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54328);
            try(var b=administrator(p,disk)){
                byte[] peer=p.a.id();
                var revocations=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,b.groupId,b.state.revocations().version()+1,StorageGroupTest.NOW,
                        List.of(peer),p.b.administratorSecret);
                // 失効した相手はメモリの検査に通らないので、受ける口は失効の前に作る。
                // A revoked peer fails the in-memory check, so the receiver is made before the revocation.
                var receiver=coordinator(p,b);
                assertTrue(receiver.receiveRevocations(revocations,disk.persistenceHooks(b)));
                assertNotNull(b.pendingRenewal(peer));
                assertTrue(receiver.receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertNull(b.peerCertificate);assertNull(b.pendingRenewal(peer));
                assertTrue(b.signerRemovedPeerForgotten);assertFalse(b.signerRemovedPeerReplaced);
                try(var loaded=disk.load(p.wall)){
                    assertNull("peer",loaded.peerCertificate);assertNull("renewal",loaded.pendingRenewal(peer));assertFalse("blocked",loaded.storageBlocked);
                }
            }
        }
    }
    /**
     * 受ける側の管理者（B）が A の証明書を出し直し、出した証明書を名簿に保存した形（{@code Port.issued} と同じく {@code saveDirectory}）。更新待ちは持たない。
     * <p>
     * A receiving administrator (B) that reissued A's certificate and saved the issued certificate in the roster (via {@code saveDirectory}, as {@code Port.issued} does). It holds no pending renewal.
     */
    static LanGroup administratorWithRoster(RosterExchangeTest.Pair p,LanControllerHarness.Disk disk)throws Exception{
        var b=LanGroup.decode(p.b.encode(),p.wall,true);
        try{
            b.certificate=signedBy(b,b.identitySecret,b.handshakeSecret,StorageGroupTest.NOW+1,b.administratorSecret);
            b.peerCertificate=p.a.certificate;b.peerAddress=ADDRESS;
            disk.enableSix();disk.save(b);
            var renewal=signedBy(b,p.a.identitySecret,p.a.handshakeSecret,p.a.certificate.issuedAt()+1,b.administratorSecret);
            var directory=new MemberDirectory(b.state);if(b.management!=null){directory.restoreSnapshot(b.management.roster);}
            directory.saved(b.certificate);directory.saved(renewal);
            disk.saveDirectory(b,directory,b.management==null?java.util.Map.of():b.management.aliases);
            assertNull(b.pendingRenewal(p.a.id()));assertSame(p.a.certificate,b.peerCertificate);
            return b;
        }catch(Exception|AssertionError failure){b.close();throw failure;}
    }
    // 名簿にある、身元が certificate と同じで発行がより新しい証明書。
    // The roster certificate with the same identity as certificate and a newer issue time.
    static AdminRecords.Record rosterRenewal(LanGroup group,AdminRecords.Record certificate){
        for(byte[] encoded:group.management.roster){var r=AdminRecords.decode(encoded);
            if(Crypto.equal(r.field(0),certificate.field(0))&&r.issuedAt()>certificate.issuedAt()){return r;}}
        throw new AssertionError("no roster renewal");
    }
    /**
     * 名簿に出し直した証明書を持つ管理者（04 §4.5。オンラインの「管理者を外す」・段階 2 の出し直しの形）: 枠を替える前に N+2（A を外す一覧）が届く。
     * 名簿の証明書は候補の一覧の管理者（B）の署名で検査を通るので、捨てずにそれに差し替えて保存する（2026-12-05 の利用者の決定）。
     * <p>
     * An administrator holding the reissued certificate in its roster (04 §4.5; the shape of the online "remove administrator" and stage-2 reissue): N+2 (the list without A) arrives before its slot is switched.
     * The roster certificate passes the check under an administrator of the candidate list (B), so the peer is replaced with it instead of being dropped (the user's decision of 2026-12-05).
     */
    @Test public void receivingAdministratorReplacesThePeerWithARosterCertificate()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54331);
            try(var b=administratorWithRoster(p,disk)){
                var renewal=rosterRenewal(b,p.a.certificate);
                long version=b.state.administrators().version();
                assertTrue(coordinator(p,b).receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertEquals(version+1,b.state.administrators().version());
                assertNotNull(b.peerCertificate);assertArrayEquals(renewal.encode(),b.peerCertificate.encode());assertEquals(ADDRESS,b.peerAddress);
                assertFalse(b.signerRemovedPeerForgotten);assertTrue(b.signerRemovedPeerReplaced);
                try(var loaded=disk.load(p.wall)){
                    assertNotNull("peer",loaded.peerCertificate);assertArrayEquals(renewal.encode(),loaded.peerCertificate.encode());
                    assertFalse("blocked",loaded.storageBlocked);assertTrue("administrator",loaded.isAdministrator());
                }
            }
        }
    }
    /**
     * 名簿の証明書が検査を通らない（ここでは A の失効）ときは、今までどおり捨てる。検査は緩めない。
     * <p>
     * When the roster certificate fails the check (here A is revoked), the peer is dropped as before. The check is not relaxed.
     */
    @Test public void receivingAdministratorDropsThePeerWhenTheRosterCertificateFailsTheCheck()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54332);
            try(var b=administratorWithRoster(p,disk)){
                rosterRenewal(b,p.a.certificate);
                var revocations=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,b.groupId,b.state.revocations().version()+1,StorageGroupTest.NOW,
                        List.of(p.a.id()),p.b.administratorSecret);
                // 失効した相手はメモリの検査に通らないので、受ける口は失効の前に作る。
                // A revoked peer fails the in-memory check, so the receiver is made before the revocation.
                var receiver=coordinator(p,b);
                assertTrue(receiver.receiveRevocations(revocations,disk.persistenceHooks(b)));
                assertTrue(receiver.receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertNull(b.peerCertificate);assertTrue(b.signerRemovedPeerForgotten);assertFalse(b.signerRemovedPeerReplaced);
                try(var loaded=disk.load(p.wall)){assertNull("peer",loaded.peerCertificate);assertFalse("blocked",loaded.storageBlocked);}
            }
        }
    }
    /**
     * 差し替える候補の保存が確定の前に失敗したら、メモリの相手・番地・更新待ちを残し、一覧も進めない。
     * <p>
     * If saving a replacing candidate fails before the commit, the in-memory peer, its address and the pending renewal stay and the list does not advance.
     */
    @Test public void failedReplacingSaveKeepsThePeerAndThePendingRenewal()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54329);
            try(var b=administrator(p,disk)){
                byte[] peer=p.a.id(),pending=b.pendingRenewal(peer);
                long version=b.state.administrators().version();var certificate=b.peerCertificate;
                disk.failSave=true;
                assertFalse(coordinator(p,b).receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertSame(certificate,b.peerCertificate);assertEquals(ADDRESS,b.peerAddress);assertArrayEquals(pending,b.pendingRenewal(peer));
                assertFalse(b.signerRemovedPeerForgotten);assertFalse(b.signerRemovedPeerReplaced);assertEquals(version,b.state.administrators().version());
                disk.failSave=false;
                try(var loaded=disk.load(p.wall)){
                    assertArrayEquals(certificate.encode(),loaded.peerCertificate.encode());assertArrayEquals(pending,loaded.pendingRenewal(peer));
                    assertEquals(version,loaded.state.administrators().version());
                }
            }
        }
    }
    /**
     * 署名者が一覧に残るときは捨てない。ほかの検査（ここでは相手の番地の形）で保存に失敗しても、相手を捨てず、一覧も保存しない。
     * <p>
     * When the signer stays in the list, nothing is dropped. Even if the save fails on another check (here the shape of the peer address), the peer is kept and the list is not saved.
     */
    @Test public void otherCheckFailuresDoNotDropThePeer()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54325);
            try(var member=member(p,disk)){
                long version=member.state.administrators().version();
                assertTrue(coordinator(p,member).receiveAdministrators(keepingA(p),disk.persistenceHooks(member)));
                assertNotNull(member.peerCertificate);
                try(var loaded=disk.load(p.wall)){assertNotNull(loaded.peerCertificate);}
                var certificate=member.peerCertificate;var receiver=coordinator(p,member);
                member.peerAddress=new java.net.InetSocketAddress("192.0.2.10",0);
                var next=AdminRecords.administrators(p.a.groupId,version+2,StorageGroupTest.NOW,member.state.administrators().bindings(),p.b.administratorSecret);
                assertFalse(receiver.receiveAdministrators(next,disk.persistenceHooks(member)));
                assertSame(certificate,member.peerCertificate);assertEquals(version+1,member.state.administrators().version());
            }
        }
    }
    /**
     * 捨てる候補の保存が確定の前に失敗したら、メモリの相手と番地を残し、一覧も進めない。
     * <p>
     * If saving a candidate that drops the peer fails before the commit, the in-memory peer and its address stay and the list does not advance.
     */
    @Test public void failedDroppingSaveKeepsThePeerInMemory()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54326);
            try(var member=member(p,disk)){
                long version=member.state.administrators().version();var certificate=member.peerCertificate;
                disk.failSave=true;
                assertFalse(coordinator(p,member).receiveAdministrators(withoutA(p),disk.persistenceHooks(member)));
                assertSame(certificate,member.peerCertificate);assertNotNull(member.peerAddress);
                assertFalse(member.signerRemovedPeerForgotten);assertEquals(version,member.state.administrators().version());
                disk.failSave=false;
                try(var loaded=disk.load(p.wall)){assertNotNull(loaded.peerCertificate);assertEquals(version,loaded.state.administrators().version());}
            }
        }
    }
    /**
     * 失効した相手の署名者も外れたときは、捨てる側に入る（前は署名者が一覧に居たので、根拠だけを確かめる道で保存できた）。04 §4.5。
     * <p>
     * When the signer of a revoked peer is also removed, the peer falls on the dropping side (before, the signer was in the list, so the evidence-only path could save it). 04 §4.5.
     */
    @Test public void revokedPeerWhoseSignerIsRemovedIsDropped()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54327);
            try(var member=member(p,disk)){
                var revocations=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,member.groupId,member.state.revocations().version()+1,StorageGroupTest.NOW,
                        List.of(p.a.id()),p.b.administratorSecret);
                // 失効した相手はメモリの検査に通らないので、受ける口は失効の前に作る（失効と署名者外しが続けて届く形）。
                // A revoked peer fails the in-memory check, so the receiver is made before the revocation (revocation and signer removal arriving back to back).
                var receiver=coordinator(p,member);
                assertTrue(receiver.receiveRevocations(revocations,disk.persistenceHooks(member)));
                assertNotNull(member.peerCertificate);
                long version=member.state.administrators().version();
                assertTrue(receiver.receiveAdministrators(withoutA(p),disk.persistenceHooks(member)));
                assertEquals(version+1,member.state.administrators().version());
                assertNull(member.peerCertificate);assertTrue(member.signerRemovedPeerForgotten);
                try(var loaded=disk.load(p.wall)){assertNull(loaded.peerCertificate);assertFalse(loaded.storageBlocked);}
            }
        }
    }
    /**
     * 停止印を消す前に止まった形（04 §4.5・§8.1）: 受けた管理者の一覧（N+2）の保存は停止印（ACTIVE）を書かず、書くのは受けた失効の保存など（立て直し・上限の印も）。読み込みは印が ACTIVE のときだけ、保存した中身を符号化し直して印の digest と比べる。
     * そこで、受けた N+2 で捨てる・差し替える・覚えを移したあと、次に受けた失効の保存で停止印を消す（{@code clear}）前に止め、読み直しても止まらない（符号化し直した形が合う）ことを確かめる。
     * <p>
     * The shape that stops before the stop marker is cleared (04 §4.5 and §8.1): saving a received administrator list (N+2) does not write the stop marker (ACTIVE); a received revocation save and the like (also recovery and the limit sentinel) do. Only while the marker is ACTIVE does the load re-encode the saved content and compare it with the marker's digest.
     * So after the received N+2 dropped, replaced or moved the memory, the next received revocation save is stopped before the stop marker is cleared ({@code clear}), and reloading must not stop (the re-encoded shape matches).
     */
    static CorePersistenceCoordinator.PersistenceHooks stopBeforeClear(CorePersistenceCoordinator.PersistenceHooks delegate){
        return new CorePersistenceCoordinator.PersistenceHooks(){
            public void active(CorePersistenceCoordinator.PersistenceRequest request){delegate.active(request);}
            public void save(CorePersistenceCoordinator.PersistenceRequest request){delegate.save(request);}
            public void save(AdminRecordStore.Snapshot snapshot){delegate.save(snapshot);}
            // 停止印を消さずに戻る（止まった形）。
            // Returns without clearing the stop marker (the stopped shape).
            public void clear(CorePersistenceCoordinator.PersistenceRequest request){}
            public void stopped(CorePersistenceCoordinator.StopReason reason){delegate.stopped(reason);}
        };
    }
    // B の署名で、関係の無い鍵を 1 つ失効させる次の失効の一覧を受け、停止印を消す前に止める。
    // Receives the next revocation list (signed by B) revoking one unrelated key, and stops before the stop marker is cleared.
    static void receiveRevocationAndStopBeforeClear(RosterExchangeTest.Pair p,LanGroup group,LanControllerHarness.Disk disk)throws Exception{
        var revocations=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,group.groupId,group.state.revocations().version()+1,StorageGroupTest.NOW,
                List.of(StoredUpdatesTest.key(150)),p.b.administratorSecret);
        assertTrue(coordinator(p,group).receiveRevocations(revocations,stopBeforeClear(disk.persistenceHooks(group))));
        assertEquals(StopMarker.Status.ACTIVE,disk.stopMarker.marker().inspect().status());
    }
    @Test public void droppedPeerAndMovedMemoryMatchTheActiveMarkerAfterAStopBeforeClear()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54340);
            try(var member=member(p,disk)){
                // 段階 2 を待つ鍵として A の管理者の鍵を覚える（N+2 で外れるので、保存の中で外した鍵へ移る）。
                // Remember A's administrator key as the key waiting for stage 2 (N+2 removes it, so the save moves it to the removed keys).
                byte[] removed=Crypto.ed25519Public(p.a.administratorSecret);
                member.restored=LanGroup.RestoredMemory.EMPTY.withPending(removed,List.of());disk.save(member);
                long version=member.state.administrators().version();
                assertTrue(coordinator(p,member).receiveAdministrators(withoutA(p),disk.persistenceHooks(member)));
                assertNull(member.peerCertificate);assertNull(member.restored.key());
                long revoked=member.state.revocations().version()+1;
                receiveRevocationAndStopBeforeClear(p,member,disk);
                try(var loaded=disk.load(p.wall)){
                    assertFalse("blocked",loaded.storageBlocked);assertEquals(version+1,loaded.state.administrators().version());
                    assertEquals(revoked,loaded.state.revocations().version());
                    assertNull(loaded.peerCertificate);assertNull(loaded.restored.key());
                    assertEquals(1,loaded.restored.removed().size());assertArrayEquals(removed,loaded.restored.removed().get(0));
                }
                assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
            }
        }
    }
    /**
     * 覚えを移す保存そのものが停止印の付いた保存の形: メモリだけで、段階 2 を待つ鍵に一覧に無い鍵を入れ、受けた失効の保存の中で外した鍵へ移させ、停止印を消す前に止める。
     * 読み直しても止まらず、鍵は外した鍵にある。
     * <p>
     * The shape where the save that moves the memory is itself the marked save: in memory only, a key absent from the list is set as the key waiting for stage 2, the received revocation save moves it to the removed keys, and processing stops before the stop marker is cleared.
     * Reloading does not stop, and the key is among the removed keys.
     */
    @Test public void memoryMovedInsideTheMarkedSaveMatchesTheActiveMarker()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54342);
            try(var member=member(p,disk)){
                byte[] absent=StoredUpdatesTest.key(151);
                byte[] removed=Crypto.ed25519Public(absent);
                assertFalse(member.state.administrators().hasEntry(removed));
                member.restored=LanGroup.RestoredMemory.EMPTY.withPending(removed,List.of());
                receiveRevocationAndStopBeforeClear(p,member,disk);
                assertNull(member.restored.key());
                try(var loaded=disk.load(p.wall)){
                    assertFalse("blocked",loaded.storageBlocked);
                    assertNull(loaded.restored.key());
                    assertEquals(1,loaded.restored.removed().size());assertArrayEquals(removed,loaded.restored.removed().get(0));
                }
                assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
            }
        }
    }
    @Test public void replacedPeerMatchesTheActiveMarkerAfterAStopBeforeClear()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54341);
            try(var b=administrator(p,disk)){
                var renewal=AdminRecords.decode(LanGroup.renewalCertificate(b.pendingRenewal(p.a.id())));
                long version=b.state.administrators().version();
                assertTrue(coordinator(p,b).receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertArrayEquals(renewal.encode(),b.peerCertificate.encode());
                receiveRevocationAndStopBeforeClear(p,b,disk);
                try(var loaded=disk.load(p.wall)){
                    assertFalse("blocked",loaded.storageBlocked);assertEquals(version+1,loaded.state.administrators().version());
                    assertArrayEquals(renewal.encode(),loaded.peerCertificate.encode());
                }
                assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
            }
        }
    }
}
