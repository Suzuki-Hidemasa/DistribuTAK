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
     * 管理者の端末でも同じ。その相手の更新待ちの証明書も一緒に消す。
     * <p>
     * The same on an administrator's device. The peer's pending renewal certificate is removed with it.
     */
    @Test public void receivingAdministratorAlsoDropsThePeersPendingRenewal()throws Exception{
        try(var p=new RosterExchangeTest.Pair()){
            var disk=new LanControllerHarness.Disk(54324);disk.enableSix();
            // Pair の b は別の保存先の管理状態を持つので、版 5 の形から読み直した写しを使う。
            // The Pair's b carries management state of another storage, so a copy re-read from the version-5 form is used.
            try(var b=LanGroup.decode(p.b.encode(),p.wall,true)){
                b.certificate=signedBy(b,b.identitySecret,b.handshakeSecret,StorageGroupTest.NOW+1,b.administratorSecret);
                b.peerCertificate=p.a.certificate;b.peerAddress=ADDRESS;
                byte[] peer=p.a.id();
                var renewal=signedBy(b,p.a.identitySecret,p.a.handshakeSecret,p.a.certificate.issuedAt()+1,b.administratorSecret);
                b.rememberRenewal(peer,renewal.encode());
                disk.save(b);
                assertTrue(coordinator(p,b).receiveAdministrators(withoutA(p),disk.persistenceHooks(b)));
                assertNull(b.peerCertificate);assertNull(b.pendingRenewal(peer));
                try(var loaded=disk.load(p.wall)){
                    assertNull("peer",loaded.peerCertificate);assertNull("renewal",loaded.pendingRenewal(peer));assertFalse("blocked",loaded.storageBlocked);
                    assertTrue("administrator",loaded.isAdministrator());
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
}
