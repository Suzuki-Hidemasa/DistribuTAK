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
            LanControllerHarness.until(()->t.m.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.PEER_CONNECTED)),t.a,t.m,t.c);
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
            LanControllerHarness.until(()->t.m.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.PEER_FAILED)),t.m,t.c);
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
            // 読んだ側（m）が、保存した相手（a）のほかへ何も送っていない。
            // The reading side (m) sent nothing to anyone but its stored peer (a).
            assertEquals(java.util.List.of(),others(t.m,t.a));
            for(String line:t.m.logs)assertFalse(line.contains("192.0.2"));
        }
    }

    /**
     * h が、保存した相手 stored のほかへ送った宛先。
     * <p>
     * The targets h sent to other than its stored peer.
     */
    static java.util.List<java.net.InetSocketAddress> others(LanControllerHarness h,LanControllerHarness stored){
        var mine=new java.net.InetSocketAddress(stored.link.address(),stored.disk.port());
        return h.link.sentTo.stream().filter(target->!target.equals(mine)).toList();
    }
    /**
     * 3 台のどれも使っていない、同じサブネットの番地（返事のない番地）。
     * <p>
     * An address on the same subnet that none of the three uses (an address with no reply).
     */
    static byte[] unused(Trio t){
        byte[] address=t.m.link.address().getAddress().clone();
        for(int last=250;;last--){
            address[3]=(byte)last;
            boolean taken=false;
            for(var h:java.util.List.of(t.a,t.m,t.c))taken|=java.util.Arrays.equals(address,h.link.address().getAddress());
            if(!taken)return address;
        }
    }
    static byte[] random32(){byte[] value=new byte[32];new java.security.SecureRandom().nextBytes(value);return value;}
    /** 試みが全部終わるまで、m の仮の時計を進める。 / Advances m's fake clock until all attempts are over. */
    static void runOut(Trio t)throws Exception{
        for(int i=0;i<40;i++){t.m.offset.addAndGet(S);t.m.tick();t.c.tick();Thread.sleep(5);}
        LanControllerHarness.until(()->t.m.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.PEER_FAILED)),t.m,t.c);
    }
    static boolean fake(io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtWire.NodeContact c,byte[] address,byte[] key){
        return c!=null&&(java.util.Arrays.equals(c.ipv4(),address)||java.util.Arrays.equals(c.handshakeKey(),key));
    }

    @Test public void forgedAddressAndKeyForARealMemberAreNotHandedOutAfterFailure()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);byte[] cid=group(t.c).id();
            byte[] address=unused(t),key=Crypto.x25519Public(random32());
            var forged=new PeerContact(address,real.udpPort(),key,real.identityPublicKey(),real.groupId());
            t.m.controller.findPeer(forged,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            runOut(t);
            assertFalse(t.m.endpoint().isEstablished(cid));
            assertFalse("偽の値を覚えない",fake(dht(t.m).directoryForTest(new DhtId(cid)),address,key));
            // 時間がたっても、偽の値は返さない（NODES の返事はこの引きを使う）。経路表に入った相手の場合は LanDhtWiringTest で確かめる。
            // あきらめた試みの核の未確認の項目は落ちる（DTAK-33。下の 2 つの試験）。
            // Even as time passes, the fake values are not returned (NODES replies use this lookup). The case of a peer in the routing table is checked in LanDhtWiringTest.
            // The core's unconfirmed entry of the abandoned attempt is dropped (DTAK-33; the two tests below).
            for(int i=0;i<5;i++){t.m.offset.addAndGet(S);t.m.tick();t.c.tick();}
            assertFalse(fake(dht(t.m).directoryForTest(new DhtId(cid)),address,key));
            assertFalse(t.m.endpoint().isDiscoveredPending(cid));
        }
    }

    /**
     * 偽の QR（本物の c の身元・返事のない番地・偽の握手の鍵）をあきらめたあと、本物の c の QR を読むと、核の 90 秒を待たずにつながる（DTAK-33）。
     * <p>
     * After giving up a forged QR code (the real c's identity, an address with no reply, a forged handshake key), reading the real c's QR code connects
     * without waiting for the core's 90 seconds (DTAK-33).
     */
    @Test public void realPeerConnectsFromThisSideAfterAForgedQrIsGivenUp()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);byte[] cid=group(t.c).id(),mid=group(t.m).id();
            var forged=new PeerContact(unused(t),real.udpPort(),Crypto.x25519Public(random32()),real.identityPublicKey(),real.groupId());
            t.m.controller.findPeer(forged,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            runOut(t);
            t.m.controller.findPeer(real,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            LanControllerHarness.until(()->t.m.endpoint().isEstablished(cid)&&t.c.endpoint().isEstablished(mid),t.a,t.m,t.c);
        }
    }

    /**
     * 偽の QR をあきらめたあと、本物の相手から始められてもつながる（DTAK-33）。読んだ側の握手の鍵を小さい方にする。
     * そうでないと、同時開始の決まりで相手の 1 通目が通ってしまい、直す前にも落ちない。
     * <p>
     * After a forged QR code is given up, a start from the real peer also connects (DTAK-33). The reader is the one with the smaller handshake key;
     * otherwise the simultaneous-start rule lets the peer's first message through and the test would not fail before the fix.
     */
    @Test public void realPeerConnectsFromItsSideAfterAForgedQrIsGivenUp()throws Exception{
        try(var t=new Trio()){
            boolean mLower=AdminRecords.compareBytes(Crypto.x25519Public(group(t.m).handshakeSecret),Crypto.x25519Public(group(t.c).handshakeSecret))<0;
            var reader=mLower?t.m:t.c;var real=mLower?t.c:t.m;
            byte[] rid=group(reader).id(),pid=group(real).id();
            var realQr=shown(real);var readerQr=shown(reader);
            byte[] address=reader.link.address().getAddress().clone();
            for(int last=250;;last--){
                address[3]=(byte)last;boolean taken=false;
                for(var h:java.util.List.of(t.a,t.m,t.c))taken|=java.util.Arrays.equals(address,h.link.address().getAddress());
                if(!taken)break;
            }
            var forged=new PeerContact(address,realQr.udpPort(),Crypto.x25519Public(random32()),realQr.identityPublicKey(),realQr.groupId());
            reader.controller.findPeer(forged,reader.controller.ticket());reader.drain();
            assertTrue(reader.ui.last.text.contains(LanController.PEER_STARTED));
            for(int i=0;i<40;i++){reader.offset.addAndGet(S);reader.tick();real.tick();Thread.sleep(5);}
            LanControllerHarness.until(()->reader.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.PEER_FAILED)),reader,real);
            real.controller.findPeer(readerQr,real.controller.ticket());real.drain();
            assertTrue(real.ui.last.text.contains(LanController.PEER_STARTED));
            LanControllerHarness.until(()->reader.endpoint().isEstablished(pid)&&real.endpoint().isEstablished(rid),t.a,t.m,t.c);
        }
    }

    @Test public void unansweredAddressGetsThreeFirstMessagesAtZeroTenTwenty()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);
            byte[] address=unused(t);
            var target=new java.net.InetSocketAddress(java.net.InetAddress.getByAddress(address),real.udpPort());
            t.m.controller.findPeer(new PeerContact(address,real.udpPort(),Crypto.x25519Public(random32()),Crypto.ed25519Public(random32()),real.groupId()),t.m.controller.ticket());
            t.m.drain();
            assertEquals(1,t.m.link.sends(target));
            var counts=new java.util.ArrayList<Long>();
            for(int i=1;i<=40;i++){t.m.offset.addAndGet(S);t.m.tick();Thread.sleep(2);counts.add(t.m.link.sends(target));}
            // 10 秒目に 2 通目、20 秒目に 3 通目。それ以降は送らない。
            // The second at 10 seconds, the third at 20 seconds, and none after that.
            assertEquals(1L,(long)counts.get(8));assertEquals(2L,(long)counts.get(10));
            assertEquals(2L,(long)counts.get(18));assertEquals(3L,(long)counts.get(20));
            assertEquals(3L,(long)counts.get(39));
            LanControllerHarness.until(()->t.m.ui.statusTexts.stream().anyMatch(text->text.contains(LanController.PEER_FAILED)),t.m);
        }
    }

    @Test public void wrongHandshakeKeyOnlyIsDropped()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);byte[] cid=group(t.c).id(),key=Crypto.x25519Public(random32());
            var forged=new PeerContact(real.address(),real.udpPort(),key,real.identityPublicKey(),real.groupId());
            t.m.controller.findPeer(forged,t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_STARTED));
            runOut(t);
            assertFalse(t.m.endpoint().isEstablished(cid));
            assertFalse(dht(t.m).nodeForTest().routing().contains(new DhtId(cid)));
            assertFalse(fake(dht(t.m).directoryForTest(new DhtId(cid)),new byte[4],key));
        }
    }

    @Test public void ownIdentityOrStoredPeerWithAnotherAddressSendsNothing()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);
            // m の身元に c の番地を付けた QR。
            // A QR code with m's identity and c's address.
            t.m.controller.findPeer(contact(real.address(),real.udpPort(),group(t.m)),t.m.controller.ticket());t.m.drain();
            assertTrue(t.m.ui.last.text.contains(LanController.PEER_REFUSED));
            assertEquals(java.util.List.of(),others(t.m,t.a));
        }
    }

    @Test public void storedPeerWithAnotherAddressSendsNothing()throws Exception{
        LanControllerHarness.Disk disk;AdminRecords.Record peer;
        try(var f=new LanControllerHarness()){
            f.create();var g=group(f);peer=StoredUpdatesTest.peer(g,71,72,LanControllerHarness.CLOCK.millis());
            f.disk.savePeer(g,peer,new java.net.InetSocketAddress("192.0.2.200",54321));disk=f.disk;
        }
        try(var h=new LanControllerHarness(disk)){
            // 保存した相手はいない（つながっていない）。その身元と握手の鍵に、別の番地を付けた QR。
            // The stored peer is absent (not connected). A QR code with its identity and handshake key and another address.
            assertFalse(h.endpoint().isEstablished(Crypto.blake2s(peer.field(0))));
            byte[] address={(byte)192,0,2,(byte)201};
            var target=new java.net.InetSocketAddress(java.net.InetAddress.getByAddress(address),54321);
            h.controller.findPeer(new PeerContact(address,54321,peer.field(1),peer.field(0),group(h).groupId),h.controller.ticket());h.drain();
            for(int i=0;i<3;i++){h.offset.addAndGet(10*S);h.tick();}
            assertFalse(h.ui.last.text.contains(LanController.PEER_STARTED));
            assertEquals(0,h.link.sends(target));
        }
    }

    @Test public void portOutsidePluginRangeSendsNothing()throws Exception{
        try(var t=new Trio()){
            var real=shown(t.c);
            for(int port:new int[]{1,1024,49151}){
                t.m.controller.findPeer(new PeerContact(real.address(),port,real.handshakePublicKey(),real.identityPublicKey(),real.groupId()),t.m.controller.ticket());
                t.m.drain();
                assertTrue(t.m.ui.last.text.contains(LanController.PEER_REFUSED));
            }
            assertEquals(java.util.List.of(),others(t.m,t.a));
        }
    }

    @Test public void revokedPeerIsRefusedWithoutSending()throws Exception{
        byte[] identity=Crypto.ed25519Public(random32());
        LanControllerHarness.Disk disk;
        try(var f=new LanControllerHarness()){
            f.create();var g=group(f);
            f.disk.state.value=f.disk.envelope.seal(RevokedStoredPeerTest.replaceRevocations(g,Crypto.blake2s(identity)));disk=f.disk;
        }
        try(var h=new LanControllerHarness(disk)){
            LanControllerHarness.until(()->h.ui.last.peer,h);
            var g=group(h);
            byte[] address=h.link.address().getAddress().clone();address[3]=(byte)(address[3]==(byte)250?249:250);
            h.controller.findPeer(new PeerContact(address,50000,Crypto.x25519Public(random32()),identity,g.groupId),h.controller.ticket());h.drain();
            assertTrue(h.ui.last.text.contains(LanController.PEER_REFUSED));
            assertEquals(0,h.link.sends(new java.net.InetSocketAddress(java.net.InetAddress.getByAddress(address),50000)));
        }
    }
}
