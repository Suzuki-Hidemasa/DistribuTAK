// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtId;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * メンバーを探す QR（peer）を出す・読む動き（第14段。02 §3・04 §5.2）。
 * <p>
 * Showing and reading the peer discovery QR code (stage 14, 02 §3, 04 §5.2).
 */
public class PeerQrTest {
    static final long S=1_000_000_000L;
    static LanGroup group(LanControllerHarness h)throws Exception{return LanBehaviourWiringTest.group(h);}
    static LanDht dht(LanControllerHarness h)throws Exception{return (LanDht)LanControllerHarness.field(h.controller,"dht");}
    static PeerContact read(byte[] pixels)throws Exception{return InvitationQr.decode(pixels,512,512,InvitationQr::parsePeer);}

    /**
     * 同じグループのメンバーで、互いを知らない 2 台（m と c）を作る。管理者の保存を写した 2 台目の管理者から c を入れ、写しは閉じる。
     * <p>
     * Makes two members of the same group that do not know each other (m and c). c joins a second administrator made from a copy of the administrator's save, and the copy is closed.
     */
    static final class Trio implements AutoCloseable {
        final LanControllerHarness a,m,c;
        Trio()throws Exception{
            a=new LanControllerHarness();a.create();
            var copy=new LanControllerHarness.Disk(LanControllerHarness.freePort());
            try(var saved=a.disk.load(LanControllerHarness.CLOCK)){
                saved.port=copy.port;copy.create(saved);
                copy.saveSync(saved,a.disk.loadSync(saved));copy.saveExternal(saved,a.disk.loadExternal(saved));
            }
            c=new LanControllerHarness();
            try(var other=new LanControllerHarness(copy)){
                c.beginJoin(other);
                LanControllerHarness.until(()->c.ui.last.member&&other.logs.contains("LAN_MEMBER_ISSUED"),other,c);
                other.controller.connect();other.drain();
                // 管理者からの 1 通目の送り直しを待つため、仮の時計を進める。
                // Advance the fake clocks to wait for the administrator's resent first message.
                for(int i=0;i<200&&group(c).peerCertificate==null;i++){other.offset.addAndGet(S);c.offset.addAndGet(S);other.tick();c.tick();Thread.sleep(5);}
                assertNotNull(group(c).peerCertificate);
            }
            m=new LanControllerHarness();
            m.beginJoin(a);
            LanControllerHarness.until(()->m.ui.last.member&&a.logs.contains("LAN_MEMBER_ISSUED"),a,m);
            a.controller.connect();a.drain();
            LanControllerHarness.until(()->group(m).peerCertificate!=null&&dht(m)!=null&&dht(c)!=null,a,m,c);
            assertFalse(m.endpoint().isEstablished(group(c).id()));
        }
        @Override public void close(){a.close();m.close();c.close();}
    }
    static PeerContact shown(LanControllerHarness h)throws Exception{
        h.controller.showPeerQr(h.controller.ticket(),512);h.drain();h.drain();
        assertNotNull(h.ui.peerPixels);
        return read(h.ui.peerPixels);
    }
    static PeerContact contact(byte[] address,int port,LanGroup g){
        return new PeerContact(address,port,Crypto.x25519Public(g.handshakeSecret),Crypto.ed25519Public(g.identitySecret),g.groupId);
    }

    @Test public void peerQrRoundTripsAndOtherKindsAreRejected()throws Exception{
        byte[] address={(byte)192,0,2,7},handshake=new byte[32],identity=new byte[32],groupId=new byte[32];
        handshake[0]=1;identity[0]=2;groupId[0]=3;
        var contact=new PeerContact(address,54321,handshake,identity,groupId);
        var decoded=read(InvitationQr.encodeText(contact.encode(),512));
        assertArrayEquals(address,decoded.address());assertEquals(54321,decoded.udpPort());
        assertArrayEquals(handshake,decoded.handshakePublicKey());assertArrayEquals(identity,decoded.identityPublicKey());assertArrayEquals(groupId,decoded.groupId());
        // ほかの種類は断る。peer を招待・控えの読み方は断る。
        // Other kinds are rejected; the invitation and backup readers reject peer.
        try(var invitation=new Invitation(address,54321,handshake,identity,new byte[32],groupId)){
            byte[] pixels=InvitationQr.encode(invitation,512);
            assertThrows(IllegalArgumentException.class,()->read(pixels));
        }
        try(var h=new LanControllerHarness()){
            h.create();h.controller.showAdminBackup(h.controller.ticket(),512);h.drain();
            byte[] pixels=h.ui.backupPixels.clone();
            assertThrows(IllegalArgumentException.class,()->read(pixels));
            Crypto.wipe(pixels);
        }
        assertThrows(IllegalArgumentException.class,()->InvitationQr.parsePeer("distributak://peer#"+"A".repeat(400)));
        assertThrows(Exception.class,()->InvitationQr.parse(contact.encode()));
        assertThrows(Exception.class,()->InvitationQr.parseBackup(contact.encode()));
    }

    @Test public void memberShowsOwnAddressPortAndKeysAsPixelsOnly()throws Exception{
        try(var h=new LanControllerHarness()){
            h.create();var g=group(h);
            assertTrue(h.ui.last.peer);
            var contact=shown(h);
            assertArrayEquals(h.link.address().getAddress(),contact.address());
            assertEquals(h.disk.port(),contact.udpPort());
            assertArrayEquals(Crypto.x25519Public(g.handshakeSecret),contact.handshakePublicKey());
            assertArrayEquals(Crypto.ed25519Public(g.identitySecret),contact.identityPublicKey());
            assertArrayEquals(g.groupId,contact.groupId());
            assertEquals(1,h.ui.peers);assertEquals(0,h.ui.qrs);assertEquals(0,h.ui.backups);
            assertTrue(h.ui.last.text.contains(LanController.PEER_QR_SHOWN));
            for(String line:h.logs)assertFalse(line.contains("peer#"));
            for(String text:h.ui.statusTexts)assertFalse(text.contains("peer#"));
        }
    }

    @Test public void noWifiAddressShowsFixedTextAndNoQr()throws Exception{
        try(var h=new LanControllerHarness()){
            h.create();var ticket=h.controller.ticket();
            h.network.current=null;
            h.controller.showPeerQr(ticket,512);h.drain();h.drain();
            assertEquals(0,h.ui.peers);assertNull(h.ui.peerPixels);
            assertFalse(h.ui.last.text.contains(LanController.PEER_QR_SHOWN));
        }
        try(var h=new LanControllerHarness()){
            h.create();h.controller.disconnect();h.drain();
            assertFalse(h.ui.last.peer);
            h.controller.showPeerQr(h.controller.ticket(),512);h.drain();h.drain();
            assertEquals(0,h.ui.peers);
            assertTrue(h.ui.last.text.contains(LanController.PEER_QR_UNAVAILABLE));
        }
    }

    @Test public void readContactConnectsAndJoinsTheDht()throws Exception{
        try(var t=new Trio()){
            var contact=shown(t.c);
            byte[] cid=group(t.c).id(),mid=group(t.m).id();
            t.m.controller.findPeer(contact,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            LanControllerHarness.until(()->t.m.endpoint().isEstablished(cid)&&t.c.endpoint().isEstablished(mid),t.a,t.m,t.c);
            LanControllerHarness.until(()->t.m.ui.last.text.contains(LanController.PEER_CONNECTED),t.a,t.m,t.c);
            // つながった相手は DHT の経路表に入る（手がかり）。
            // The connected peer goes into the DHT routing table (as a hint).
            LanControllerHarness.until(()->dht(t.m).nodeForTest().routing().contains(new DhtId(cid)),t.a,t.m,t.c);
            // 読んだ相手は揮発の相手。保存した相手（管理者）は変えない。
            // The peer read is a volatile peer; the stored peer (the administrator) is unchanged.
            assertArrayEquals(group(t.a).id(),Crypto.blake2s(group(t.m).peerCertificate.field(0)));
            for(var peer:t.m.endpoint().knownPeers()){assertFalse(java.util.Arrays.equals(cid,Crypto.blake2s(peer.identityKey())));}
            for(String line:t.m.logs){assertFalse(line.contains("192.0.2"));}
            // もう一度読むと、すでにつながっていると出す。
            // Reading it again says it is already connected.
            t.m.controller.findPeer(contact,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_ALREADY));
        }
    }
    @Test public void identityThatDoesNotMatchTheHandshakeIsDropped()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);
            byte[] other=new byte[32];new java.security.SecureRandom().nextBytes(other);
            byte[] wrongIdentity=Crypto.ed25519Public(other),wrongId=Crypto.blake2s(wrongIdentity),cid=group(t.c).id();
            var forged=new PeerContact(real.address(),real.udpPort(),real.handshakePublicKey(),wrongIdentity,real.groupId());
            t.m.controller.findPeer(forged,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            // 試みを全部終えるまで時計を進める。
            // Advance the clock until all attempts are over.
            for(int i=0;i<40;i++){t.m.offset.addAndGet(S);t.m.tick();t.c.tick();Thread.sleep(5);}
            LanControllerHarness.until(()->t.m.ui.last.text.contains(LanController.PEER_FAILED),t.m,t.c);
            assertFalse(t.m.endpoint().isEstablished(wrongId));
            assertFalse(t.m.endpoint().isEstablished(cid));
            assertFalse(t.m.endpoint().isDiscoveredPending(wrongId));
            assertNull(t.m.endpoint().peerAddress(cid));
            assertFalse(dht(t.m).nodeForTest().routing().contains(new DhtId(cid)));
        }
    }

    @Test public void otherGroupAndUnusableAddressesSendNothing()throws Exception{
        try(var t=new Trio()){
            var g=group(t.c);int port=t.c.disk.port();byte[] cid=g.id();
            byte[] good=t.c.link.address().getAddress();
            byte[] otherGroup=g.groupId.clone();otherGroup[0]^=1;
            var refused=new java.util.ArrayList<PeerContact>();
            refused.add(new PeerContact(good,port,Crypto.x25519Public(g.handshakeSecret),Crypto.ed25519Public(g.identitySecret),otherGroup));
            for(byte[] address:new byte[][]{{0,0,0,0},{(byte)255,(byte)255,(byte)255,(byte)255},{(byte)224,0,0,1},{127,0,0,1},
                    {(byte)192,0,2,0},{(byte)192,0,2,(byte)255},{(byte)198,51,100,1},t.m.link.address().getAddress(),new byte[16]})
                refused.add(contact(address,port,g));
            // 自分の QR も断る。
            // Its own QR code is also refused.
            refused.add(contact(t.m.link.address().getAddress(),t.m.disk.port(),group(t.m)));
            int before=t.c.link.received.get();
            for(var value:refused){
                t.m.ui.statusTexts.clear();
                t.m.controller.findPeer(value,t.m.controller.ticket());t.m.drain();
                assertTrue(t.m.ui.last.text.contains(LanController.PEER_REFUSED));
                assertFalse(t.m.endpoint().isDiscoveredPending(cid));
            }
            for(int i=0;i<5;i++){t.m.tick();t.c.tick();}
            assertEquals(before,t.c.link.received.get());
            for(String line:t.m.logs)assertFalse(line.contains("192.0.2"));
        }
    }
}
