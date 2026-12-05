// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.CotSync;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.AuthenticatedPeer;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtId;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtPeers;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtWire;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DiscoveryRecord;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DiscoveryStatus;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SessionManager;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * DHT の配線（答え 196・197）の試験。偽の口で順序・時間・失敗を、2 台のハーネスで見つける道・画面・消去の順を確かめる。
 * <p>
 * Tests of the DHT wiring (answers 196 and 197). A fake wire checks order, timing and failures; a two-harness setup checks the discovery path, the screen and the order of erasure.
 */
public class LanDhtWiringTest {
    private static final long S=LanDht.SECOND;

    /** 偽の端点側。相手はいない。 */
    private static final class FakeWire implements LanDht.Wire {
        int generations;
        /** 対になった相手（本物の握手で作ったもの）。無ければ相手はいない。 */
        AuthenticatedPeer peer;
        byte[] session;
        /**
         * 本物の口（UdpEndpoint.sendIfSession・EndpointWire.authenticated）と同じく、今のセッションと番号が違えば断るか（DTAK-16）。
         * <p>
         * Whether to refuse an id that differs from the current session, like the real wire (UdpEndpoint.sendIfSession, EndpointWire.authenticated) (DTAK-16).
         */
        boolean strict;
        final List<byte[]> sent=new ArrayList<>();
        /**
         * 対の相手のほかの相手の今の番号（DTAK-16 の数の試験用）。無い相手は null。
         * <p>
         * Current ids of peers other than the paired one (for the DTAK-16 count tests). null for a peer without a session.
         */
        final java.util.Map<DhtId,byte[]> others=new java.util.HashMap<>();
        /** sessionId・sessionIds を呼ばれた回数。 / How many times sessionId and sessionIds were called. */
        int sessionIdCalls,sessionIdsCalls;
        private byte[] current(byte[] id){return peer!=null&&java.util.Arrays.equals(id,peer.id().bytes())?session:others.get(new DhtId(id));}
        @Override public byte[] sessionId(byte[] id){sessionIdCalls++;return current(id);}
        @Override public List<byte[]> sessionIds(List<byte[]> ids){
            sessionIdsCalls++;
            List<byte[]> out=new ArrayList<>();
            for(byte[] id:ids)out.add(current(id));
            return out;
        }
        @Override public AuthenticatedPeer authenticated(byte[] id,byte[] sessionId){
            if(strict&&!java.util.Arrays.equals(sessionId,session)) {
                return null;
            }
            return peer!=null&&java.util.Arrays.equals(id,peer.id().bytes())?peer:null;
        }
        @Override public boolean send(byte[] id,byte[] sessionId,byte[] plain){
            if(peer==null) {
                return false;
            }
            if(strict&&!java.util.Arrays.equals(sessionId,session)) {
                return false;
            }
            sent.add(plain.clone());
            return true;
        }
        final List<byte[]> released=new ArrayList<>();
        @Override public boolean release(byte[] id){released.add(id.clone());return true;}
        int started;
        // 始めた宛先と、始めるときに投げる例外（メンバーを探す QR の試験用）。
        // The targets started and an exception to throw on start (for the peer discovery QR tests).
        final List<InetSocketAddress> startedTo=new ArrayList<>();
        RuntimeException startFailure;
        /**
         * start と abandon を呼ばれた順に、値つきで残す（DTAK-33）。形は「start:」か「abandon:」のあとに値。
         * <p>
         * Records start and abandon calls with their values in call order (DTAK-33). The form is "start:" or "abandon:" followed by the values.
         */
        final List<String> calls=new ArrayList<>();
        static String values(byte[] node,byte[] handshakeKey,InetSocketAddress address){
            return java.util.Arrays.toString(node)+"/"+java.util.Arrays.toString(handshakeKey)+"/"+address;
        }
        @Override public void start(byte[] node,byte[] handshakeKey,InetSocketAddress address){
            // 相手がいないので、始めた回数だけ数える
            started++;
            startedTo.add(address);
            calls.add("start:"+values(node,handshakeKey,address));
            if(startFailure!=null) {
                throw startFailure;
            }
        }
        @Override public boolean abandon(byte[] node,byte[] handshakeKey,InetSocketAddress address){
            calls.add("abandon:"+values(node,handshakeKey,address));
            return true;
        }
        long count(String call){return calls.stream().filter(call::equals).count();}
        @Override public long nextGeneration(){
            generations++;
            return generations;
        }
    }

    private static final class Rig {
        final List<String> events=new CopyOnWriteArrayList<>();
        final List<String> logs=new CopyOnWriteArrayList<>();
        final List<Integer> bounds=new ArrayList<>();
        final AtomicLong nanos=new AtomicLong(1_000L*S);
        final AtomicLong wallMillis=new AtomicLong(1_800_000_000_000L);
        final FakeWire wire=new FakeWire();
        boolean failReserve;
        boolean rejoining;
        boolean issuerThrows;
        boolean storedThrows;
        long nextVersion=42;
        int jitterValue;
        LanDht dht;
        final byte[] group=new byte[32];
        final byte[] secret=new byte[32];
        final byte[] handshake;
        final byte[] ipv4={(byte)192,0,2,5};
        /** 対になった相手の番号（保存してある相手）。無ければ null。 */
        byte[] stored;

        Rig() {
            this(0);
        }

        Rig(int firstJitter) {
            jitterValue=firstJitter;
            java.util.Arrays.fill(group,(byte)1);
            java.util.Arrays.fill(secret,(byte)7);
            handshake=Crypto.x25519Public(secret);
            Clock wall=new Clock() {
                @Override public ZoneId getZone(){return ZoneId.of("UTC");}
                @Override public Clock withZone(ZoneId zone){return this;}
                @Override public Instant instant(){return Instant.ofEpochMilli(wallMillis.get());}
                @Override public long millis(){return wallMillis.get();}
            };
            LanDht.Config cfg=new LanDht.Config();
            cfg.groupId=group;
            cfg.self=DhtId.fromIdentityPublicKey(Crypto.ed25519Public(secret));
            cfg.ipv4=ipv4;
            cfg.prefix=24;
            cfg.wire=wire;
            cfg.nanos=nanos::get;
            cfg.wall=wall;
            cfg.jitter=new Random() {
                @Override public int nextInt(int bound){bounds.add(bound);return Math.min(jitterValue,bound-1);}
            };
            cfg.reserve=()->{
                events.add("reserve");
                if(failReserve) {
                    throw new IllegalStateException("version-store-secret-text");
                }
                long version=nextVersion;
                nextVersion=version+1;
                return version;
            };
            cfg.issuer=(version,signedAt)->{
                events.add("issue:"+version);
                if(issuerThrows) {
                    throw new IllegalStateException("totp-secret-text psk-secret-text");
                }
                return DiscoveryRecord.issue(group,secret,handshake,ipv4,4000,version,signedAt);
            };
            cfg.rejoining=()->rejoining;
            cfg.storedPeer=()->{
                if(storedThrows) {
                    throw new IllegalStateException("stored-peer-secret-text");
                }
                return stored;
            };
            cfg.log=logs::add;
            dht=new LanDht(cfg);
        }

        /** 本物の握手で作った相手を、偽の口の向こうの対の相手にする。 */
        void pair(AuthenticatedPeer peer) {
            wire.peer=peer;
            wire.session=new byte[16];
            java.util.Arrays.fill(wire.session,(byte)9);
            stored=peer.id().bytes();
        }
        /** 偽の口へ最後に送られたもの。 */
        DhtWire.Message lastSent() {
            return DhtWire.parse(wire.sent.get(wire.sent.size()-1));
        }
        /** 相手から来たことにして、DHT へ渡す。 */
        boolean deliver(byte[] wireBytes) {
            return dht.receive(wire.peer.id().bytes(),wire.session,wireBytes);
        }
        DiscoveryRecord signed(long version) {
            return DiscoveryRecord.issue(group,secret,handshake,ipv4,4000,version,wallMillis.get());
        }
        void at(long seconds){nanos.set(1_000L*S+seconds*S);}
        void step(long seconds){at(seconds);dht.step();}
        long count(String name){return events.stream().filter(name::equals).count();}
        long reserves(){return count("reserve");}
    }

    // ---- 偽の口: 版の予約・署名・公開の順 ----
    @Test public void reservesVersionBeforeSigning() {
        Rig rig=new Rig();
        rig.step(0);
        assertEquals(List.of("reserve","issue:42"),rig.events);
    }

    @Test public void reservationFailureSkipsSigningAndRetriesAfterOneMinute() {
        Rig rig=new Rig();
        rig.failReserve=true;
        rig.step(0);
        assertEquals(List.of("reserve"),rig.events);
        assertEquals(1,rig.dht.reserveFailures());
        assertTrue(rig.logs.contains("DHT_VERSION_RESERVE_FAILED"));
        rig.step(30);
        assertEquals(1,rig.reserves());
        rig.step(61);
        assertEquals(2,rig.reserves());
        assertEquals(2,rig.dht.reserveFailures());
        assertEquals(0,rig.events.stream().filter(e->e.startsWith("issue")).count());
        rig.failReserve=false;
        rig.step(125);
        assertEquals(List.of("reserve","reserve","reserve","issue:42"),rig.events);
        assertTrue(rig.dht.active());
    }

    @Test public void nothingIsReservedWhileRejoining() {
        Rig rig=new Rig();
        rig.rejoining=true;
        for(int t=0;t<10;t++) {
            rig.step(t);
        }
        assertTrue(rig.events.isEmpty());
        rig.rejoining=false;
        rig.step(10);
        assertEquals(List.of("reserve","issue:42"),rig.events);
    }

    @Test public void buttonDoesNothingDuringRejoinOrNegativeWallClock() {
        Rig rig=new Rig();
        rig.rejoining=true;
        assertEquals(LanDht.WAIT,rig.dht.press());
        rig.rejoining=false;
        rig.wallMillis.set(-5);
        assertEquals(LanDht.WAIT,rig.dht.press());
        assertTrue(rig.events.isEmpty());
        assertEquals(0,rig.dht.reserveFailures());
    }

    @Test public void buttonWithoutPeerReservesNothing() {
        Rig rig=new Rig();
        assertEquals(LanDht.NO_PEER,rig.dht.press());
        assertEquals(LanDht.NO_PEER,rig.dht.result());
        assertTrue(rig.events.isEmpty());
    }

    @Test public void negativeWallClockStopsPublishingButKeepsDht() {
        Rig rig=new Rig();
        rig.wallMillis.set(-1);
        rig.step(0);
        rig.step(400);
        assertTrue(rig.events.isEmpty());
        assertTrue(rig.dht.active());
        rig.wallMillis.set(1_800_000_000_000L);
        rig.step(401);
        assertEquals(List.of("reserve","issue:42"),rig.events);
    }

    @Test public void receiveIgnoresNonDhtPacketsAndNegativeWallClock() {
        Rig rig=new Rig();
        byte[] peer=new byte[32];
        byte[] session=new byte[32];
        assertFalse(rig.dht.receive(peer,session,new byte[]{1,2,3}));
        rig.wallMillis.set(-1);
        assertFalse("DHT の線でなければ負の時計でも false",rig.dht.receive(peer,session,new byte[]{1,2,3}));
        // 正しい DHT の線は、負の時計のあいだは何も書き換えずに捨てる。拒否ではない（true）
        assertTrue(rig.dht.receive(peer,session,DhtWire.ping(rig.group,new byte[16])));
        assertEquals(0,rig.dht.volatileCount());
        assertEquals(0,rig.wire.started);
    }

    // ---- ばらつき・周期・時計 ----
    @Test public void jitterIsDrawnBelowFiveMinutesAndDelaysFirstPublish() {
        Rig rig=new Rig();
        assertEquals(List.of(LanDht.JITTER_MILLIS+1,LanDht.JITTER_MILLIS+1),rig.bounds.subList(0,2));
        Rig maximum=new Rig(LanDht.JITTER_MILLIS);
        maximum.step(0);
        maximum.step(299);
        assertTrue(maximum.events.isEmpty());
        maximum.step(300);
        assertEquals(List.of("reserve","issue:42"),maximum.events);
    }

    @Test public void republishesEveryHour() {
        Rig rig=new Rig();
        rig.step(0);
        assertEquals(1,rig.reserves());
        rig.step(30*60);
        assertEquals(1,rig.reserves());
        rig.step(60*60+1);
        assertEquals(2,rig.reserves());
        assertEquals(List.of("reserve","issue:42","reserve","issue:43"),rig.events);
    }

    @Test public void monotonicClockGoingBackDropsWorkAndRestartsBase() {
        Rig rig=new Rig();
        rig.step(0);
        assertEquals(1,rig.wire.generations);
        rig.step(900);
        // 単調時計が戻った。世代を進め、起点を取り直す（最大のばらつきは次に引く）
        rig.jitterValue=LanDht.JITTER_MILLIS;
        rig.step(100);
        assertEquals(2,rig.wire.generations);
        assertEquals(1,rig.reserves());
        assertTrue(rig.dht.active());
    }

    // ---- 止める・失敗 ----
    @Test public void closeIsIdempotentAndStopsEverything() {
        Rig rig=new Rig();
        rig.dht.close();
        rig.dht.close();
        assertEquals(1,rig.logs.stream().filter("DHT_CLOSED"::equals).count());
        assertFalse(rig.dht.active());
        assertEquals(0,rig.dht.routingSize());
        assertEquals(LanDht.NO_PEER,rig.dht.press());
        assertFalse(rig.dht.receive(new byte[32],new byte[32],new byte[]{0x08,0x02,0x4A,0}));
        rig.step(5);
        assertTrue(rig.events.isEmpty());
    }

    @Test public void exceptionDisablesOnlyDhtWithoutLeakingText() {
        Rig rig=new Rig();
        rig.issuerThrows=true;
        rig.step(0);
        assertFalse(rig.dht.active());
        assertTrue(rig.logs.contains("DHT_FAILED"));
        for(String line:rig.logs) {
            assertFalse(line,line.contains("secret"));
        }
        rig.issuerThrows=false;
        rig.step(10);
        assertEquals(List.of("reserve","issue:42"),rig.events);
        assertEquals(LanDht.NO_PEER,rig.dht.press());
    }

    // ---- 2 台のハーネス ----
    private static String dhtText(LanControllerHarness h) {
        String t=h.ui.last.text;
        int i=t.indexOf("DHT");
        return i<0?"":t.substring(i);
    }

    private static void advance(LanControllerHarness a,LanControllerHarness m,int seconds) throws Exception {
        // 1 回に進める時間は DHT の要求の待ち時間（3 秒）より短くする。
        // 長く進めると、返事が届く前に待ちが期限切れになり、相手が「あり」から外れて試験が不安定になる。
        for(int s=0;s<seconds;s+=2) {
            a.offset.addAndGet(2L*S);
            m.offset.addAndGet(2L*S);
            for(int k=0;k<2;k++) {
                a.tick();
                m.tick();
                Thread.sleep(8);
            }
        }
    }

    private static void connected(LanControllerHarness admin,LanControllerHarness member) throws Exception {
        connectedWithoutWaiting(admin,member);
        advance(admin,member,360);
    }

    private static void connectedWithoutWaiting(LanControllerHarness admin,LanControllerHarness member) throws Exception {
        admin.create();
        member.beginJoin(admin);
        LanControllerHarness.until(()->member.ui.last.member&&admin.logs.contains("LAN_MEMBER_ISSUED"),admin,member);
        admin.controller.connect();
        admin.drain();
        LanControllerHarness.until(()->member.logs.stream().anyMatch(x->x.startsWith("LAN_ESTABLISHED"))&&admin.logs.stream().anyMatch(x->x.startsWith("LAN_ESTABLISHED")),admin,member);
    }

    private static void settle(LanControllerHarness admin,LanControllerHarness member) throws Exception {
        for(int i=0;i<40;i++) {
            admin.tick();
            member.tick();
            Thread.sleep(10);
        }
    }



    private static LanDht dhtOf(LanControllerHarness h) throws Exception {
        return (LanDht)LanControllerHarness.field(h.controller,"dht");
    }

    // ---- 揮発の相手の数のずれ（R-2）----
    /** 別の相手（Rig の外にいる、握手の相手になる）を NODES で教え、LanDht に握手を始めさせる。 */
    private static void startUnansweredHandshake(Rig rig) {
        DhtWire.Message ask=null;
        for(int t=1;t<10&&ask==null;t++) {
            rig.step(t);
            answerProbes(rig);
            for(int i=0;i<rig.wire.sent.size();i++) {
                DhtWire.Message m=DhtWire.parse(rig.wire.sent.get(i));
                if(m.op()==DhtWire.Op.FIND_NODE) {
                    ask=m;
                }
            }
        }
        assertNotNull("探しものが始まっている",ask);
        byte[] otherSecret=new byte[32];
        java.util.Arrays.fill(otherSecret,(byte)3);
        DhtWire.NodeContact other=new DhtWire.NodeContact(DhtId.fromIdentityPublicKey(Crypto.ed25519Public(otherSecret)),
            Crypto.x25519Public(otherSecret),new byte[]{(byte)192,0,2,9},4000);
        assertTrue(rig.deliver(DhtWire.nodes(rig.group,ask.requestId(),ask.target(),ask.page(),true,List.of(other))));
        for(int t=10;t<40&&rig.wire.started==0;t++) {
            rig.step(t);
        }
        assertTrue("握手を始めている",rig.wire.started>=1);
    }

    @Test public void volatileCountReturnsAfterAHandshakeEndsWithoutSession() throws Exception {
        Rig rig=new Rig(0);
        rig.pair(realPeer());
        startUnansweredHandshake(rig);
        assertEquals("始めた握手の相手を数える",1,rig.dht.volatileCount());
        // 相手が出てこないまま、試みの寿命（90 秒）が過ぎる
        for(int t=30;t<=130;t+=5) {
            rig.step(t);
        }
        assertEquals("握手がセッションなしで終わったら数は戻る",0,rig.dht.volatileCount());
    }

    @Test public void volatileCountDropsAPeerThatBecomesTheStoredPeer() throws Exception {
        AuthenticatedPeer peer=realPeer();
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        // 保存していない相手から DHT のパケットが来て、揮発の相手として数える
        rig.wire.peer=peer;
        rig.wire.session=new byte[16];
        java.util.Arrays.fill(rig.wire.session,(byte)9);
        assertTrue(rig.deliver(DhtWire.ping(rig.group,new byte[16])));
        assertEquals(1,rig.dht.volatileCount());
        // その相手が保存した相手になった（加入が認められた）。保存の相手は揮発ではない
        rig.stored=peer.id().bytes();
        rig.step(1);
        assertEquals("保存した相手は揮発の数から外れる",0,rig.dht.volatileCount());
    }

    @Test public void volatileCountDropsAPeerWhosePacketArrivesAfterItBecameStored() throws Exception {
        AuthenticatedPeer peer=realPeer();
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        rig.wire.peer=peer;
        rig.wire.session=new byte[16];
        java.util.Arrays.fill(rig.wire.session,(byte)9);
        assertTrue(rig.deliver(DhtWire.ping(rig.group,new byte[16])));
        assertEquals(1,rig.dht.volatileCount());
        // 1 歩も進めず、保存した相手になったあとの次のパケットだけで数から外れる
        rig.stored=peer.id().bytes();
        assertTrue(rig.deliver(DhtWire.ping(rig.group,new byte[16])));
        assertEquals(0,rig.dht.volatileCount());
    }

    // ---- 揮発の相手のセッションの作り直し（DTAK-16）----
    /**
     * 保存していない相手と DHT を交わし、「あり」にする。偽の口は本物と同じく、今の番号と違う送りを断る。
     * <p>
     * Exchange DHT with a peer that is not stored and make it YES. The fake wire refuses a send whose id differs from the current one, like the real wire.
     */
    private static Rig volatileYesRig(AuthenticatedPeer peer) {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        rig.wire.strict=true;
        rig.wire.peer=peer;
        rig.wire.session=new byte[16];
        java.util.Arrays.fill(rig.wire.session,(byte)9);
        assertTrue(rig.deliver(DhtWire.ping(rig.group,new byte[16])));
        rig.step(1);
        answerProbes(rig);
        assertEquals("揮発の相手として数える",1,rig.dht.volatileCount());
        assertTrue("「あり」になっている",rig.dht.dispatcherForTest().peers().isYes(peer.id()));
        return rig;
    }

    @Test public void renewedSessionOfVolatilePeerReachesTheCoreWithoutTraffic() throws Exception {
        AuthenticatedPeer peer=realPeer();
        Rig rig=volatileYesRig(peer);
        // 2 分の作り直し（needsRehandshake）で番号が変わる。相手からは DHT の線がまだ来ない
        // The 2-minute renewal (needsRehandshake) changes the id. No DHT message has come from the peer yet
        byte[] renewed=new byte[16];
        java.util.Arrays.fill(renewed,(byte)10);
        rig.wire.session=renewed;
        rig.step(125);
        assertArrayEquals("核は 1 歩のうちに新しい番号を知る",renewed,rig.dht.dispatcherForTest().peers().sessionOf(peer.id()));
        assertEquals("作り直しは揮発の数を変えない",1,rig.dht.volatileCount());
        // 問い合わせは新しい番号で送れる（古い番号のままなら偽の口が断る）
        // A request can be sent with the new id (the fake wire refuses it if the old id is kept)
        int before=rig.wire.sent.size();
        assertTrue("新しい番号で送れる",rig.dht.dispatcherForTest().findValueFrom(peer.contact(),rig.signed(42).key(),found->{}));
        assertEquals(before+1,rig.wire.sent.size());
        DhtWire.Message ask=rig.lastSent();
        assertEquals(DhtWire.Op.FIND_VALUE,ask.op());
        // 応答も通る（「あり」のまま、待ちが片付く）
        // The reply also goes through (still YES, and the pending request is settled)
        DiscoveryRecord record=rig.signed(42);
        assertTrue(rig.deliver(DhtWire.value(rig.group,ask.requestId(),record.key(),record.encode())));
        assertTrue(rig.dht.dispatcherForTest().peers().isYes(peer.id()));
        // もう一度作り直しても続く
        // It keeps working after another renewal
        byte[] again=new byte[16];
        java.util.Arrays.fill(again,(byte)11);
        rig.wire.session=again;
        rig.step(250);
        assertArrayEquals(again,rig.dht.dispatcherForTest().peers().sessionOf(peer.id()));
        assertTrue(rig.dht.dispatcherForTest().findValueFrom(peer.contact(),rig.signed(42).key(),found->{}));
    }

    @Test public void lateDhtPacketOnTheOldSessionDoesNotTurnTheCoreBack() throws Exception {
        AuthenticatedPeer peer=realPeer();
        Rig rig=volatileYesRig(peer);
        byte[] old=rig.wire.session.clone();
        byte[] renewed=new byte[16];
        java.util.Arrays.fill(renewed,(byte)10);
        rig.wire.session=renewed;
        rig.step(125);
        // 作り直しの前に列に入っていた古い番号の線が、あとから届く
        // A message on the old id, queued before the renewal, arrives later
        assertTrue(rig.dht.receive(peer.id().bytes(),old,DhtWire.ping(rig.group,new byte[16])));
        assertArrayEquals("核の番号は今の番号のまま",renewed,rig.dht.dispatcherForTest().peers().sessionOf(peer.id()));
    }

    /**
     * 試験用の相手の番号（n ごとに違う）。
     * <p>
     * A peer id for tests (different for each n).
     */
    private static DhtId fakeId(int n) {
        byte[] b=new byte[32];
        b[0]=(byte)0x5A;
        b[30]=(byte)(n>>>8);
        b[31]=(byte)n;
        return new DhtId(b);
    }

    private static byte[] fakeSession(int n) {
        byte[] b=new byte[16];
        b[0]=(byte)n;
        b[1]=(byte)(n>>>8);
        b[15]=(byte)0x33;
        return b;
    }

    @SuppressWarnings("unchecked")
    private static java.util.Map<DhtId,byte[]> seenOf(Rig rig) throws Exception {
        return (java.util.Map<DhtId,byte[]>)LanControllerHarness.field(rig.dht,"seen");
    }

    /** LanDht の sessionSeen（核へ番号を知らせる口）を呼ぶ。 / Calls LanDht.sessionSeen (tells the core an id). */
    private static void tell(Rig rig,DhtId peer,byte[] session) throws Exception {
        var m=LanDht.class.getDeclaredMethod("sessionSeen",DhtId.class,byte[].class);
        m.setAccessible(true);
        m.invoke(rig.dht,peer,session);
    }

    /**
     * 256 台を核へ知らせたあとの 1 歩で、端点への問い合わせは「まとめて 1 回」（= SessionManager.refresh が 1 回）だけ。
     * 1 台ずつの sessionId は呼ばない（直す前は 256 回呼び、1 回ごとに refresh を通っていた。DTAK-16）。
     * <p>
     * After 256 peers were told to the core, one step asks the endpoint only once in bulk (= one SessionManager.refresh).
     * sessionId per peer is not called (before the fix it was called 256 times, each running refresh; DTAK-16).
     */
    @Test public void followRenewalsAsksTheEndpointOnceForAllPeers() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        rig.step(0);
        for(int n=0;n<LanDht.MAX_SEEN;n++) {
            rig.wire.others.put(fakeId(n),fakeSession(n));
            tell(rig,fakeId(n),fakeSession(n));
        }
        assertEquals(LanDht.MAX_SEEN,seenOf(rig).size());
        rig.wire.sessionIdCalls=0;
        rig.wire.sessionIdsCalls=0;
        rig.step(1);
        assertEquals("まとめて 1 回",1,rig.wire.sessionIdsCalls);
        assertEquals("1 台ずつは尋ねない",0,rig.wire.sessionIdCalls);
        // 1 台が作り直されたら、次の 1 歩で核が新しい番号を知る（問い合わせはやはり 1 回）。
        // When one peer is renewed, the core learns the new id in the next step (still one query).
        rig.wire.others.put(fakeId(7),fakeSession(1000));
        rig.step(2);
        assertEquals(2,rig.wire.sessionIdsCalls);
        assertEquals(0,rig.wire.sessionIdCalls);
        assertArrayEquals(fakeSession(1000),rig.dht.dispatcherForTest().peers().sessionOf(fakeId(7)));
        assertArrayEquals(fakeSession(1000),seenOf(rig).get(fakeId(7)));
    }

    /**
     * followRenewals はセッションの無い相手を飛ばし（核の番号も seen も変えない）、戻ってきたら新しい番号を知らせる（DTAK-16）。
     * <p>
     * followRenewals skips a peer without a session (neither the core's id nor seen changes), and tells the new id when it comes back (DTAK-16).
     */
    @Test public void followRenewalsSkipsAPeerWithoutSessionAndTellsItWhenItComesBack() throws Exception {
        AuthenticatedPeer peer=realPeer();
        Rig rig=volatileYesRig(peer);
        byte[] old=rig.wire.session.clone();
        rig.wire.session=null;
        rig.step(10);
        assertArrayEquals("セッションが無い間は核の番号を変えない",old,rig.dht.dispatcherForTest().peers().sessionOf(peer.id()));
        assertArrayEquals("seen にも残る",old,seenOf(rig).get(peer.id()));
        byte[] back=new byte[16];
        java.util.Arrays.fill(back,(byte)12);
        rig.wire.session=back;
        rig.step(11);
        assertArrayEquals("戻ったら新しい番号を知らせる",back,rig.dht.dispatcherForTest().peers().sessionOf(peer.id()));
    }

    /**
     * seen が上限のとき、いちばん古い項目が生きた相手でも押し出さず、セッションの無い項目から先に落とす（DTAK-16）。
     * <p>
     * When seen is full, a live peer is not evicted even if it is the oldest; an entry without a session is dropped first (DTAK-16).
     */
    @Test public void aFullSeenDropsAnEntryWithoutSessionBeforeALivePeer() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        rig.step(0);
        for(int n=0;n<LanDht.MAX_SEEN;n++) {
            tell(rig,fakeId(n),fakeSession(n));
            // 2 番目（n=1）だけ、peerForgotten を待つ間のもう無いセッション。ほかは生きている。
            // Only the second one (n=1) is a session that is gone while waiting for peerForgotten; the others are live.
            if(n!=1)rig.wire.others.put(fakeId(n),fakeSession(n));
        }
        DhtId newcomer=fakeId(LanDht.MAX_SEEN);
        rig.wire.others.put(newcomer,fakeSession(LanDht.MAX_SEEN));
        tell(rig,newcomer,fakeSession(LanDht.MAX_SEEN));
        var seen=seenOf(rig);
        assertEquals(LanDht.MAX_SEEN,seen.size());
        assertTrue("いちばん古い生きた相手は残る",seen.containsKey(fakeId(0)));
        assertFalse("セッションの無い項目を落とす",seen.containsKey(fakeId(1)));
        assertTrue(seen.containsKey(newcomer));
    }

    /**
     * 時計を進めずに両方を回し、条件が成り立つまで実時間で待つ（最大 15 秒）。stuck が成り立つ間だけ、
     * 両方の仮の時計を 1 秒ずつ進める（探りが NO・未確認のまま止まったときの探り直しの予定を進めるため。DTAK-32 の形）。
     * 探りの途中（PROBING）は時計を進めないので、本物の UDP の往復が遅くても 3 秒の期限を仮の時計で越えない。
     * <p>
     * Tick both without advancing the clock and wait in real time until the condition holds (up to 15 seconds). Only while stuck holds,
     * advance both fake clocks by one second (to move the next probe forward when a probe ended as NO or unknown; the DTAK-32 form).
     * The clock is not advanced during a probe (PROBING), so a slow real UDP round trip does not pass the 3-second limit on the fake clock.
     */
    private static void untilStepping(String what,LanControllerHarness.Check check,LanControllerHarness.Check stuck,
            LanControllerHarness a,LanControllerHarness m) throws Exception {
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(15);
        while(!check.ok()) {
            if(System.nanoTime()>end) {
                throw new AssertionError(what);
            }
            if(stuck.ok()) {
                a.offset.addAndGet(S);
                m.offset.addAndGet(S);
            }
            a.tick();
            m.tick();
            Thread.sleep(5);
        }
    }

    /**
     * h から見た相手の探りが止まっているか（「あり」でも探りの途中でもない）。
     * <p>
     * Whether h's probe of the peer has stopped (neither YES nor in the middle of a probe).
     */
    private static boolean probeStopped(LanControllerHarness h,DhtId peer) throws Exception {
        DhtPeers.State state=dhtOf(h).dispatcherForTest().peers().state(peer);
        return state!=DhtPeers.State.YES&&state!=DhtPeers.State.PROBING;
    }

    /**
     * 核の覚えた番号が、端点の今の番号と同じか。
     * <p>
     * Whether the id held by the core equals the endpoint's current id.
     */
    private static boolean coreFollows(LanControllerHarness h,byte[] peerId) throws Exception {
        byte[] current=h.endpoint().sessionId(peerId);
        return current!=null&&java.util.Arrays.equals(current,dhtOf(h).dispatcherForTest().peers().sessionOf(new DhtId(peerId)));
    }

    /**
     * 本物の端点と SessionManager で: 両側とも相手を保存した相手として扱わない（揮発）とき、作り直しのあとも両側の核が新しい番号を知り、
     * DHT の問い合わせ（ボタンの STORE → FIND_VALUE）が両方向で通る。直す前は両側の核が古い番号のまま止まる。
     * <p>
     * With the real endpoint and SessionManager: when neither side treats the other as stored (volatile), both cores learn the id after a renewal
     * and DHT requests (the button's STORE then FIND_VALUE) succeed in both directions. Before the fix both cores stay on the old id and stall.
     */
    @Test public void realRenewalKeepsDhtBetweenVolatilePeersOnBothSides() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            settle(admin,member);
            byte[] adminId=LanBehaviourWiringTest.group(admin).id();
            byte[] memberId=LanBehaviourWiringTest.group(member).id();
            // 2 台のハーネスでは互いに保存した相手なので、両側の DHT から相手を保存していない相手（揮発）に見せる。
            // In the two-harness setup each side stores the other, so make the peer look unstored (volatile) to both DHTs.
            for(var h:List.of(admin,member)) {
                ((LanDht.Config)LanControllerHarness.field(dhtOf(h),"cfg")).storedPeer=()->null;
            }
            DhtId a=new DhtId(adminId);
            DhtId m=new DhtId(memberId);
            untilStepping("作り直しの前に両側の核が今の番号で「あり」",()->dhtOf(admin).dispatcherForTest().peers().isYes(m)
                    &&dhtOf(member).dispatcherForTest().peers().isYes(a)&&coreFollows(admin,memberId)&&coreFollows(member,adminId),
                    ()->probeStopped(admin,m)||probeStopped(member,a),admin,member);
            byte[] previous=admin.endpoint().sessionId(memberId);
            admin.offset.addAndGet(5L*S);
            member.offset.addAndGet(5L*S);
            admin.endpoint().start(memberId);
            LanProofRenewalTest.until(()->admin.endpoint().sessionId(memberId)!=null
                    &&!java.util.Arrays.equals(previous,admin.endpoint().sessionId(memberId))
                    &&java.util.Arrays.equals(admin.endpoint().sessionId(memberId),member.endpoint().sessionId(adminId)),admin,member);
            // 番号はこのあと相手の側の作り直しでまた変わり得るので、比べるのはいつも端点の今の番号
            // The id may change again by a renewal from the other side, so always compare with the endpoint's current id
            // followRenewals は 1 歩ごとに走るので、時計を進めずに待つ。
            // followRenewals runs on every step, so wait without advancing the clock.
            untilStepping("作り直しのあと両側の核が今の番号を知る",()->coreFollows(admin,memberId)&&coreFollows(member,adminId),()->false,admin,member);
            for(var h:List.of(member,admin)) {
                LanDht dht=dhtOf(h);
                h.controller.rescanDht();
                h.drain();
                LanControllerHarness.until(()->dht.foundCount()+dht.notFoundCount()>=1,admin,member);
                assertEquals("作り直しのあとも問い合わせと応答が通る",1,dht.foundCount());
            }
        }
    }

    // ---- DHT が無いときの DHT のパケット（L-3）----
    @Test public void dhtPacketWithoutDhtIsRejectedAndNeverReachesSync() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connectedWithoutWaiting(admin,member);
            byte[] memberId=((LanGroup)LanControllerHarness.field(member.controller,"group")).id();
            byte[] adminId=((LanGroup)LanControllerHarness.field(admin.controller,"group")).id();
            // 360 秒進めると背景の公開とセッション更新が測定に混ざる。
            // 初回公開の前に両側を閉じ、DHT が止まったあとの受信だけを確かめる。
            var stop=LanController.class.getDeclaredMethod("stopDht");
            stop.setAccessible(true);
            for(var harness:List.of(admin,member)) {
                harness.work.execute(()->{
                    try {stop.invoke(harness.controller);}
                    catch(ReflectiveOperationException failure) {throw new AssertionError(failure);}
                });
                harness.drain();
                assertNull(dhtOf(harness));
            }
            // 接続成立時にすでに送られた DHT のパケットも、基準を取る前に処理する。
            settle(admin,member);
            var syncBefore=((CotSync)LanControllerHarness.field(member.controller,"sync")).statistics();
            long rejectBefore=(Long)LanControllerHarness.field(member.controller,"reject");
            byte[] adminSession=admin.endpoint().sessionId(memberId),memberSession=member.endpoint().sessionId(adminId);
            try {
                assertNotNull("送る側のセッションがある",adminSession);
                assertTrue("両側が同じセッションを使う",java.util.Arrays.equals(adminSession,memberSession));
                for(int i=0;i<3;i++) {
                    assertTrue(admin.endpoint().sendIfSession(memberId,adminSession,DhtWire.ping(new byte[32],new byte[16])));
                }
                // 拒否と数えられるか、同期の数が動くか（同期へ渡ってしまった）のどちらかまで待つ
                LanControllerHarness.until("DHT のパケットが処理される",()->{
                    var now=((CotSync)LanControllerHarness.field(member.controller,"sync")).statistics();
                    return (Long)LanControllerHarness.field(member.controller,"reject")>=rejectBefore+3
                        ||now.received()!=syncBefore.received()||now.rejected()!=syncBefore.rejected()||now.unknown()!=syncBefore.unknown();
                },admin,member);
                var syncAfter=((CotSync)LanControllerHarness.field(member.controller,"sync")).statistics();
                assertEquals("同期へは渡らない（受信）",syncBefore.received(),syncAfter.received());
                assertEquals("同期へは渡らない（拒否）",syncBefore.rejected(),syncAfter.rejected());
                assertEquals("同期へは渡らない（不明）",syncBefore.unknown(),syncAfter.unknown());
                assertEquals("DHT が無いので 3 件とも拒否と数える",rejectBefore+3,(long)(Long)LanControllerHarness.field(member.controller,"reject"));
            } catch(AssertionError failure) {
                throw new AssertionError(dhtRejectionDiagnostics(admin,member,adminId,memberId,adminSession,memberSession,rejectBefore),failure);
            } finally {
                Crypto.wipe(adminSession);Crypto.wipe(memberSession);
            }
        }
    }

    /** 値は出さず、拒否の数と通信/キューの状態だけを残す。 */
    private static String dhtRejectionDiagnostics(LanControllerHarness admin,LanControllerHarness member,
            byte[] adminId,byte[] memberId,byte[] adminSession,byte[] memberSession,long rejectBefore) throws Exception {
        byte[] adminNow=admin.endpoint().sessionId(memberId),memberNow=member.endpoint().sessionId(adminId);
        try {
            return "DHT_DIAGNOSTICS rejectBefore="+rejectBefore
                +" rejectAfter="+LanControllerHarness.field(member.controller,"reject")
                +" adminSessionPresent="+(adminNow!=null)+" memberSessionPresent="+(memberNow!=null)
                +" adminSessionUnchanged="+java.util.Arrays.equals(adminSession,adminNow)
                +" memberSessionUnchanged="+java.util.Arrays.equals(memberSession,memberNow)
                +" sessionsMatch="+(adminNow!=null&&java.util.Arrays.equals(adminNow,memberNow))
                +" memberDatagrams="+member.link.received.get()
                +" inboxQueued="+((SyncInbox)LanControllerHarness.field(member.controller,"inbox")).size()
                +" adminWorkQueued="+admin.work.tasks.size()+" memberWorkQueued="+member.work.tasks.size()
                +" mainQueued="+(admin.main.tasks.size()+member.main.tasks.size());
        } finally {Crypto.wipe(adminNow);Crypto.wipe(memberNow);}
    }

    // ---- 例外で止めたあとの片づけ（R-3）----
    private static InetSocketAddress sameLan(Rig rig,int last) throws Exception {
        byte[] a=rig.ipv4.clone();
        a[3]=(byte)last;
        return new InetSocketAddress(java.net.InetAddress.getByAddress(a),4000);
    }

    /** 預かりに期限前の記録を 1 件入れる（自分の記録を自分の表へ入れる道を使う）。 */
    private static void putUnexpiredRecord(Rig rig) {
        DiscoveryRecord record=rig.signed(1);
        assertEquals(DiscoveryStatus.ACCEPTED,rig.dht.storeForTest().putOwn(record.nodeId(),record.encode()));
        assertEquals("期限前の記録が預かりに 1 件ある",1,rig.dht.storeForTest().size());
    }

    @Test public void faultDiscardsCoreMemoryReleasesVolatilePeersAndStopsAcceptingReplies() throws Exception {
        Rig rig=new Rig(0);
        rig.pair(realPeer());
        startUnansweredHandshake(rig);
        assertEquals(1,rig.dht.volatileCount());
        int routingBefore=rig.dht.nodeForTest().routing().size();
        assertTrue("止まる前は経路表に相手がいる",routingBefore>=1);
        assertTrue("止まる前は同じサブネットの返事を受ける",rig.dht.allowsReply(sameLan(rig,77)));
        assertTrue(rig.wire.released.isEmpty());
        putUnexpiredRecord(rig);
        // 保存の相手を読む口が例外を出す。次の 1 歩で DHT だけが止まる
        rig.storedThrows=true;
        rig.step(200);
        assertFalse(rig.dht.active());
        assertTrue(rig.logs.contains("DHT_FAILED"));
        assertEquals("核の経路表を捨てる",0,rig.dht.nodeForTest().routing().size());
        assertEquals("期限前の預かりも全部捨てる",0,rig.dht.storeForTest().size());
        assertEquals("預かりの合計の大きさも 0",0L,rig.dht.storeForTest().encodedBytes());
        assertEquals("数えていた揮発の相手を放す",1,rig.wire.released.size());
        assertEquals(0,rig.dht.volatileCount());
        assertFalse("止まったあとは返事を受けない",rig.dht.allowsReply(sameLan(rig,77)));
        for(String log:rig.logs) {
            assertFalse(log,log.contains("secret"));
        }
    }

    @Test public void closedDhtDoesNotAcceptRepliesEither() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        assertTrue(rig.dht.allowsReply(sameLan(rig,77)));
        putUnexpiredRecord(rig);
        rig.dht.close();
        assertFalse(rig.dht.allowsReply(sameLan(rig,77)));
        assertEquals("閉じたら期限前の預かりも全部捨てる",0,rig.dht.storeForTest().size());
        assertEquals(0L,rig.dht.storeForTest().encodedBytes());
    }

    // ---- 公開のばらつき（jitter）を試験から決められること（R-1）----
    @Test public void controllerUsesTheInjectedJitterForTheFirstPublish() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            admin.jitterValue=0;
            member.jitterValue=0;
            connectedWithoutWaiting(admin,member);
            advance(admin,member,30);
            assertTrue("ばらつき 0 なら最初の公開は 30 秒以内に起きる",member.disk.reserves>=1);
        }
    }

    @Test public void maximumJitterKeepsTheFirstPublishBeyondFiveMinutes() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            assertEquals(LanDht.JITTER_MILLIS,member.jitterValue);
            connectedWithoutWaiting(admin,member);
            advance(admin,member,240);
            assertEquals("上限のばらつきなら 4 分では公開しない",0,member.disk.reserves);
            advance(admin,member,120);
            assertTrue("5 分を過ぎれば公開する",member.disk.reserves>=1);
        }
    }

    @Test public void buttonFindsOwnRecordOnceAndRespectsOneMinuteFloor() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            // ボタンの間隔を測る前に背景の握手を終え、メンバー始動の新しいセッションへそろえる。
            // 360秒の経過で必要になった再握手や答え212のFIRSTを、検索の要求と重ねない。
            settle(admin,member);
            byte[] adminId=LanBehaviourWiringTest.group(admin).id(),memberId=LanBehaviourWiringTest.group(member).id();
            var adminSessions=(SessionManager)LanControllerHarness.field(admin.endpoint(),"sessions");
            var memberSessions=(SessionManager)LanControllerHarness.field(member.endpoint(),"sessions");
            LanControllerHarness.until(()->!adminSessions.isHandshaking(memberId)&&!memberSessions.isHandshaking(adminId),admin,member);
            byte[] previous=member.endpoint().sessionId(adminId);
            admin.offset.addAndGet(5L*S);member.offset.addAndGet(5L*S);member.endpoint().start(adminId);
            LanProofRenewalTest.until(()->member.endpoint().sessionId(adminId)!=null
                    &&!java.util.Arrays.equals(previous,member.endpoint().sessionId(adminId))
                    &&java.util.Arrays.equals(member.endpoint().sessionId(adminId),admin.endpoint().sessionId(memberId))
                    &&!member.endpoint().isPeerInitiatedSession(adminId,member.endpoint().sessionId(adminId)),admin,member);
            LanDht dht=dhtOf(member);
            assertNotNull(dht);
            var memberDispatcher=(io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtDispatcher)LanControllerHarness.field(dht,"dispatcher");
            var adminDispatcher=(io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtDispatcher)LanControllerHarness.field(dhtOf(admin),"dispatcher");
            DhtId a=new DhtId(adminId),m=new DhtId(memberId);
            // Noiseの切替だけでなく、DHTのセッションの覚えが両側で追いつくまで待つ。
            LanControllerHarness.until(()->memberDispatcher.peers().isYes(a)&&adminDispatcher.peers().isYes(m)
                    &&java.util.Arrays.equals(memberDispatcher.peers().sessionOf(a),member.endpoint().sessionId(adminId))
                    &&java.util.Arrays.equals(adminDispatcher.peers().sessionOf(m),admin.endpoint().sessionId(memberId)),admin,member);
            assertTrue(dht.routingSize()>=1);
            int before=member.disk.reserves;
            member.controller.rescanDht();
            member.drain();
            LanControllerHarness.until(()->dht.foundCount()+dht.notFoundCount()>=1,admin,member);
            member.tick();
            assertTrue(dhtText(member),dhtText(member).contains(LanDht.FOUND));
            assertEquals(1,dht.foundCount());
            assertEquals(0,dht.notFoundCount());
            assertEquals(before+1,member.disk.reserves);
            // すぐもう一度押しても予約も送信もしない
            member.controller.rescanDht();
            member.drain();
            assertTrue(dhtText(member),dhtText(member).contains(LanDht.WAIT));
            assertEquals(before+1,member.disk.reserves);
            assertEquals(1,dht.foundCount());
            // 1 分たてば押せる。押すたびに版を取って署名し直す
            advance(admin,member,70);
            member.controller.rescanDht();
            member.drain();
            // 固定の時間ではなく、結果が出るまで待つ（全体実行で、返事が settle の間に間に合わないことがあった）
            LanControllerHarness.until(()->dht.foundCount()+dht.notFoundCount()>=2,admin,member);
            member.tick();
            assertTrue(dhtText(member),dhtText(member).contains(LanDht.FOUND));
            assertEquals(2,dht.foundCount());
            assertTrue(member.disk.reserves>=before+2);
        }
    }

    @Test public void lookupOverlappingMemberFirstRecoversAtNextPermittedPress()throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);settle(admin,member);
            byte[] adminId=LanBehaviourWiringTest.group(admin).id(),memberId=LanBehaviourWiringTest.group(member).id();
            var dht=dhtOf(member);int before=member.disk.reserves;
            var receiver=io.github.hidemas_suzuki_aka_ziek.distributak.core.UdpEndpoint.class.getDeclaredField("receiver");receiver.setAccessible(true);
            var original=(io.github.hidemas_suzuki_aka_ziek.distributak.core.UdpEndpoint.Receiver)receiver.get(admin.endpoint());
            var drop=new java.util.concurrent.atomic.AtomicBoolean(true);var stored=new java.util.concurrent.atomic.AtomicInteger();
            receiver.set(admin.endpoint(),new io.github.hidemas_suzuki_aka_ziek.distributak.core.UdpEndpoint.Receiver(){
                public void receive(byte[] peer,byte[] plain){original.receive(peer,plain);}
                public void receive(byte[] peer,byte[] session,byte[] plain){
                    if(drop.get()&&DhtWire.isDht(plain)&&DhtWire.parse(plain).op()==DhtWire.Op.STORE){stored.incrementAndGet();return;}
                    original.receive(peer,session,plain);
                }
            });
            member.controller.rescanDht();member.drain();
            LanControllerHarness.until(()->stored.get()>0,admin,member);
            byte[] old=member.endpoint().sessionId(adminId);
            admin.offset.addAndGet(5L*S);member.offset.addAndGet(5L*S);admin.endpoint().start(memberId);
            LanProofRenewalTest.until(()->member.endpoint().sessionId(adminId)!=null
                    &&!java.util.Arrays.equals(old,member.endpoint().sessionId(adminId))
                    &&member.endpoint().isPeerInitiatedSession(adminId,member.endpoint().sessionId(adminId)),admin,member);
            byte[] administratorStarted=member.endpoint().sessionId(adminId);
            // 検索が進行中のまま、答え212によるメンバーのFIRSTを通す。
            LanProofRenewalTest.until(()->member.endpoint().sessionId(adminId)!=null
                    &&!java.util.Arrays.equals(administratorStarted,member.endpoint().sessionId(adminId))
                    &&!member.endpoint().isPeerInitiatedSession(adminId,member.endpoint().sessionId(adminId)),admin,member);
            drop.set(false);
            LanControllerHarness.until(()->dht.notFoundCount()==1,admin,member);
            assertEquals(0,dht.foundCount());assertEquals(before+1,member.disk.reserves);
            advance(admin,member,70);
            member.controller.rescanDht();member.drain();
            LanControllerHarness.until(()->dht.foundCount()+dht.notFoundCount()>=2,admin,member);
            assertEquals(1,dht.foundCount());assertEquals(1,dht.notFoundCount());assertEquals(before+2,member.disk.reserves);
        }
    }

    // ---- 見つかったかの判定（M6）: 偽の口の向こうの相手が、自分の記録と違う返事をしたとき ----
    /** 本物の握手で 2 台をつなぎ、片方が持つ相手（本物の確立済み）を取り出す。閉じたあとも相手の値は使える。 */
    private static AuthenticatedPeer realPeer() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            List<AuthenticatedPeer> peers=dhtOf(member).nodeForTest().routing().nearest(new DhtId(new byte[32]),8);
            assertFalse(peers.isEmpty());
            return peers.get(0);
        }
    }

    /** PING には PONG を返し、「あり」の相手にする。 */
    private static void answerProbes(Rig rig) {
        for(int i=0;i<rig.wire.sent.size();i++) {
            DhtWire.Message m=DhtWire.parse(rig.wire.sent.get(i));
            if(m.op()==DhtWire.Op.PING) {
                assertTrue(rig.deliver(DhtWire.pong(rig.group,m.requestId())));
            }
        }
    }

    /** 押して STORE を受けさせ、FIND_VALUE まで進める。返り値は FIND_VALUE の要求。 */
    private static DhtWire.Message pressUntilFindValue(Rig rig,long version) {
        assertNull(rig.dht.press());
        DhtWire.Message store=rig.lastSent();
        assertEquals(DhtWire.Op.STORE,store.op());
        DhtId key=rig.signed(version).key();
        assertTrue(rig.deliver(DhtWire.storeResult(rig.group,store.requestId(),key,DhtWire.StoreStatus.ACCEPTED)));
        DhtWire.Message ask=rig.lastSent();
        assertEquals(DhtWire.Op.FIND_VALUE,ask.op());
        return ask;
    }

    private static Rig pairedRig(AuthenticatedPeer peer) {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        rig.pair(peer);
        rig.step(10);
        answerProbes(rig);
        return rig;
    }

    @Test public void matchingOwnRecordIsFoundThroughTheFakeWire() throws Exception {
        Rig rig=pairedRig(realPeer());
        DhtWire.Message ask=pressUntilFindValue(rig,42);
        DiscoveryRecord mine=rig.signed(42);
        assertTrue(rig.deliver(DhtWire.value(rig.group,ask.requestId(),mine.key(),mine.encode())));
        assertEquals(LanDht.FOUND,rig.dht.result());
        assertEquals(1,rig.dht.foundCount());
        assertEquals(0,rig.dht.notFoundCount());
    }

    @Test public void previousVersionOfOwnRecordIsNotFound() throws Exception {
        Rig rig=pairedRig(realPeer());
        DhtWire.Message ask=pressUntilFindValue(rig,42);
        DiscoveryRecord previous=rig.signed(41);
        assertTrue(rig.deliver(DhtWire.value(rig.group,ask.requestId(),previous.key(),previous.encode())));
        assertEquals(LanDht.NOT_FOUND,rig.dht.result());
        assertEquals(0,rig.dht.foundCount());
        assertEquals(1,rig.dht.notFoundCount());
    }

    @Test public void resendOfReplyToEarlierRequestIsNotFound() throws Exception {
        Rig rig=pairedRig(realPeer());
        // 1 回目: 版 42 で見つかる。その返事をとっておく
        DhtWire.Message first=pressUntilFindValue(rig,42);
        DiscoveryRecord firstRecord=rig.signed(42);
        byte[] firstReply=DhtWire.value(rig.group,first.requestId(),firstRecord.key(),firstRecord.encode());
        assertTrue(rig.deliver(firstReply));
        assertEquals(1,rig.dht.foundCount());
        // 1 分たって 2 回目（版 43）。相手は 1 回目の返事をそのまま送り直す
        rig.step(70);
        answerProbes(rig);
        DhtWire.Message second=pressUntilFindValue(rig,43);
        assertNotEquals(java.util.Arrays.toString(first.requestId()),java.util.Arrays.toString(second.requestId()));
        rig.deliver(firstReply);
        assertEquals(1,rig.dht.foundCount());
        assertEquals(0,rig.dht.notFoundCount());
        // 本当の返事が来るまで「見つかった」にならない
        DiscoveryRecord secondRecord=rig.signed(43);
        assertTrue(rig.deliver(DhtWire.value(rig.group,second.requestId(),secondRecord.key(),secondRecord.encode())));
        assertEquals(2,rig.dht.foundCount());
    }

    @Test public void reservationFailureOnButtonShowsNotFoundWithoutSending() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            LanDht dht=dhtOf(member);
            member.disk.failReserve=true;
            member.controller.rescanDht();
            member.drain();
            assertTrue(dhtText(member),dhtText(member).contains(LanDht.NOT_FOUND));
            assertEquals(1,dht.notFoundCount());
            assertEquals(0,dht.foundCount());
            assertTrue(member.logs.contains("DHT_VERSION_RESERVE_FAILED"));
        }
    }

    @Test public void screenShowsThreeCountsAndNothingSensitive() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            member.controller.rescanDht();
            member.drain();
            settle(admin,member);
            for(var node:List.of(admin,member)) {
                String text=dhtText(node);
                assertTrue(text,text.contains("DHT 経路表: "));
                assertTrue(text,text.contains("預かり: "));
                assertTrue(text,text.contains("検証で拒否: "));
                assertFalse(text,text.contains("192.0.2."));
                assertFalse(text,text.matches("(?s).*[0-9a-f]{16}.*"));
                for(String line:node.logs) {
                    if(line.contains("DHT")) {
                        assertTrue(line,line.matches("[A-Z0-9_]+"));
                    }
                    assertFalse(line,line.contains("192.0.2."));
                }
            }
        }
    }

    @Test public void networkLossDropsDhtAndRestartsWithNewState() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            assertNotNull(dhtOf(member));
            var link=member.network.current;
            member.network.current=null;
            member.network.changed.run();
            member.drain();
            assertNull(dhtOf(member));
            assertTrue(member.logs.contains("DHT_CLOSED"));
            assertFalse(member.ui.last.text,member.ui.last.text.contains("DHT 経路表"));
            member.network.current=link;
            member.network.changed.run();
            member.drain();
            member.controller.connect();
            member.drain();
            LanControllerHarness.until("dht restarts",()->dhtOf(member)!=null,admin,member);
            assertEquals(0,dhtOf(member).storedRecords());
        }
    }

    @Test public void eraseStopsPortThenDiscardsDhtMemoryThenDeletesStorage() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            List<String> order=new CopyOnWriteArrayList<>();
            member.link.afterIoClose=()->order.add("port closed; dht closed="+member.logs.contains("DHT_CLOSED"));
            member.disk.afterStop=()->order.add("storage next; dht closed="+member.logs.contains("DHT_CLOSED"));
            member.controller.erase();
            member.drain();
            assertEquals(List.of("port closed; dht closed=false","storage next; dht closed=true"),order);
        }
    }

    @Test public void forgottenVolatilePeerLeavesNoSpeedBagOrYesMark() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            connected(admin,member);
            LanDht dht=dhtOf(member);
            byte[] peer=dht.nodeForTest().routing().nearest(DhtId.fromIdentityPublicKey(Crypto.ed25519Public(new byte[32])),8).get(0).id().bytes();
            DhtId id=new DhtId(peer);
            assertTrue(dht.dispatcherForTest().peers().isYes(id));
            dht.peerForgotten(peer);
            assertFalse(dht.dispatcherForTest().peers().isYes(id));
        }
    }

    // ---- 同じ Wi-Fi の IPv4 LAN だけ（答え 162・181 (1)、legal Q107 (1)） ----
    private static InetSocketAddress at(int ip,int port) throws Exception {
        byte[] b={(byte)(ip>>>24),(byte)(ip>>>16),(byte)(ip>>>8),(byte)ip};
        return new InetSocketAddress(java.net.InetAddress.getByAddress(b),port);
    }

    @Test public void repliesAreAcceptedOnlyFromTheSameIpv4Subnet() throws Exception {
        Rig rig=new Rig();
        int own=(192<<24)|(0<<16)|(2<<8)|5;
        assertTrue(rig.dht.allowsReply(at(own+10,50000)));
        // 別のサブネット・自分・ブロードキャスト・ポート 0・IPv6・null は受けない
        assertFalse(rig.dht.allowsReply(at((192<<24)|(0<<16)|(3<<8)|5,50000)));
        assertFalse(rig.dht.allowsReply(at(own,50000)));
        assertFalse(rig.dht.allowsReply(at((192<<24)|(0<<16)|(2<<8)|255,50000)));
        assertFalse(rig.dht.allowsReply(at(own+10,0)));
        assertFalse(rig.dht.allowsReply(new InetSocketAddress(java.net.InetAddress.getByName("2001:db8::1"),50000)));
        assertFalse(rig.dht.allowsReply(null));
    }

    @Test public void controllerPassesTheWifiPrefixToTheDhtNetwork() throws Exception {
        try(var admin=new LanControllerHarness();var member=new LanControllerHarness()) {
            admin.link.prefix=26;
            member.link.prefix=26;
            connected(admin,member);
            LanDht dht=dhtOf(member);
            assertNotNull(dht);
            byte[] own=member.link.address.getAddress();
            int ip=((own[0]&0xff)<<24)|((own[1]&0xff)<<16)|((own[2]&0xff)<<8)|(own[3]&0xff);
            int mask=-1<<6;
            int base=ip&mask;
            int inside=base+((ip-base+1<63)?(ip-base+1):((ip-base)>1?1:2));
            int outside=(base+64)+1;
            assertTrue(dht.allowsReply(at(inside,50000)));
            assertFalse(dht.allowsReply(at(outside,50000)));
        }
    }

    // ---- メンバーを探す QR（04 §5.2）----
    /** 試験用の番号と握手の鍵（seed から作る）。 / An id and a handshake key for tests (made from a seed). */
    private static byte[][] qrPeer(int seed) {
        byte[] secret=new byte[32];
        java.util.Arrays.fill(secret,(byte)seed);
        return new byte[][]{DhtId.fromIdentityPublicKey(Crypto.ed25519Public(secret)).bytes(),Crypto.x25519Public(secret)};
    }

    /** QR の偽の番地か握手の鍵を持つか。 / Whether it carries the fake address or handshake key of the QR code. */
    private static boolean fake(DhtWire.NodeContact c,byte[] address,byte[] key) {
        return c!=null&&(java.util.Arrays.equals(c.ipv4(),address)||java.util.Arrays.equals(c.handshakeKey(),key));
    }

    @Test public void qrValuesAreNotServedInNodesOrDirectory() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        AuthenticatedPeer peer=realPeer();
        rig.pair(peer);
        rig.step(1);
        answerProbes(rig);
        assertTrue(rig.dht.dispatcherForTest().peers().isYes(peer.id()));
        assertTrue(rig.dht.nodeForTest().routing().contains(peer.id()));
        // 実在のメンバー（経路表にいる）の身元に、偽の番地と握手の鍵を付けた QR。
        // A QR code with a real member's identity (in the routing table) and a fake address and handshake key.
        byte[] address={(byte)192,0,2,(byte)200};
        byte[] key=qrPeer(77)[1];
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(peer.id().bytes(),key,address,50000));
        for(int t=2;t<=45;t++) {
            rig.step(t);
        }
        assertFalse("経路表の相手の引きに QR の偽の値を返さない",fake(rig.dht.directoryForTest(peer.id()),address,key));
        int before=rig.wire.sent.size();
        assertTrue(rig.deliver(DhtWire.findNode(rig.group,new byte[16],peer.id(),0)));
        for(int i=before;i<rig.wire.sent.size();i++) {
            DhtWire.Message m=DhtWire.parse(rig.wire.sent.get(i));
            if(m.op()==DhtWire.Op.NODES) {
                for(DhtWire.NodeContact c:m.contacts()) {
                    assertFalse("NODES に QR の偽の値を載せない",fake(c,address,key));
                }
            }
        }
    }

    @Test public void refusedQrStartIsNotRemembered() {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        byte[][] x=qrPeer(21);
        byte[] address={(byte)192,0,2,(byte)201};
        rig.wire.startFailure=new SecurityException("refused");
        assertEquals(LanDht.ContactStart.REFUSED,rig.dht.startContact(x[0],x[1],address,50000));
        assertNull(rig.dht.directoryForTest(new DhtId(x[0])));
        assertFalse(rig.dht.contactPending(x[0]));
        // ほかの例外で止まったときも覚えない。
        // Nothing is remembered when it stops with another exception either.
        rig.wire.startFailure=new IllegalStateException("busy");
        assertEquals(LanDht.ContactStart.UNAVAILABLE,rig.dht.startContact(x[0],x[1],address,50000));
        assertNull(rig.dht.directoryForTest(new DhtId(x[0])));
        // 送れたあと、つながらずにあきらめたときも覚えない。
        // Nothing is remembered after it was sent and given up without a connection.
        rig.wire.startFailure=null;
        rig.at(0);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],address,50000));
        assertNull(rig.dht.directoryForTest(new DhtId(x[0])));
        for(int t=1;t<=40;t++) {
            rig.step(t);
        }
        assertNull(rig.dht.directoryForTest(new DhtId(x[0])));
    }

    @Test public void unansweredQrPeerGetsFirstMessagesAtZeroTenTwentyOnly() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        byte[][] x=qrPeer(22);
        byte[] address={(byte)192,0,2,(byte)202};
        rig.at(0);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],address,50000));
        List<Integer> at=new ArrayList<>();
        at.add(0);
        for(int t=1;t<=60;t++) {
            int before=rig.wire.started;
            rig.step(t);
            if(rig.wire.started>before) {
                at.add(t);
            }
            if(t<30) {
                assertTrue(rig.dht.contactPending(x[0]));
            }
        }
        assertEquals(List.of(0,10,20),at);
        assertFalse("30 秒であきらめる",rig.dht.contactPending(x[0]));
        assertEquals(0,rig.dht.volatileCount());
        // あきらめたとき、試みと同じ値で核の未確認の項目を 1 回だけ落とす（DTAK-33）。
        // On giving up, the core's unconfirmed entry is dropped exactly once with the attempt's values (DTAK-33).
        String values=FakeWire.values(x[0],x[1],new InetSocketAddress(InetAddress.getByAddress(address),50000));
        assertEquals(1,rig.wire.count("abandon:"+values));
        assertEquals("abandon:"+values,rig.wire.calls.get(rig.wire.calls.size()-1));
    }

    @Test public void qrContactsAreCappedAtMaxContacts() {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        for(int i=0;i<LanDht.MAX_CONTACTS;i++) {
            byte[][] x=qrPeer(30+i);
            assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],new byte[]{(byte)192,0,2,(byte)(100+i)},50000));
        }
        byte[][] over=qrPeer(60);
        int before=rig.wire.started;
        assertEquals(LanDht.ContactStart.UNAVAILABLE,rig.dht.startContact(over[0],over[1],new byte[]{(byte)192,0,2,(byte)150},50000));
        assertEquals("上限を超えた相手には送らない",before,rig.wire.started);
    }

    @Test public void qrPortOutsidePluginRangeIsRefusedWithoutSending() {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        byte[][] x=qrPeer(23);
        byte[] address={(byte)192,0,2,(byte)203};
        for(int port:new int[]{0,1,53,1024,49151,65536}) {
            assertEquals(LanDht.ContactStart.REFUSED,rig.dht.startContact(x[0],x[1],address,port));
        }
        assertEquals("範囲の外には送らない",0,rig.wire.started);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],address,65535));
        byte[][] y=qrPeer(24);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(y[0],y[1],new byte[]{(byte)192,0,2,(byte)204},49152));
    }

    // ---- DTAK-33: あきらめた QR の試みの核の未確認の項目を落とす（04 §5.2）----
    // ---- DTAK-33: dropping the core's unconfirmed entry of an abandoned QR attempt (04 §5.2) ----

    /**
     * 送り直しで核が断った（SecurityException）ときも、試みと同じ値で 1 回だけ落とし、試みを終える。
     * <p>
     * When the core refuses a resend (SecurityException), the entry is also dropped exactly once with the attempt's values and the attempt ends.
     */
    @Test public void refusedQrResendDropsTheCoreEntryOnce() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        byte[][] x=qrPeer(26);
        byte[] address={(byte)192,0,2,(byte)206};
        rig.at(0);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],address,50000));
        String values=FakeWire.values(x[0],x[1],new InetSocketAddress(InetAddress.getByAddress(address),50000));
        assertEquals(0,rig.wire.count("abandon:"+values));
        rig.wire.startFailure=new SecurityException("refused");
        for(int t=1;t<=10;t++) {
            rig.step(t);
        }
        assertEquals(List.of("start:"+values,"start:"+values,"abandon:"+values),rig.wire.calls);
        assertFalse(rig.dht.contactPending(x[0]));
        assertEquals(0,rig.dht.volatileCount());
        // 30 秒を過ぎても、もう落とさない（試みは終わっている）。
        // After 30 seconds nothing more is dropped (the attempt has ended).
        for(int t=11;t<=40;t++) {
            rig.step(t);
        }
        assertEquals(1,rig.wire.count("abandon:"+values));
    }

    /**
     * DHT の発見が同じ値で始めた握手と重なっていたら、QR のあきらめで核の項目は落ちるが、DHT は次の予定で同じ値で始め直す。
     * 始め直してつながることは、核の UdpEndpointDiscoveredStartTest で確かめる。
     * <p>
     * If a handshake started with the same values by DHT discovery overlaps, giving up the QR attempt drops the core's entry, but the DHT starts again
     * with the same values at its next scheduled time. That such a restart connects is checked in the core's UdpEndpointDiscoveredStartTest.
     */
    @Test public void dhtHandshakeWithTheSameValuesStartsAgainAfterTheQrDrop() throws Exception {
        Rig rig=new Rig(0);
        rig.pair(realPeer());
        byte[] otherSecret=new byte[32];
        java.util.Arrays.fill(otherSecret,(byte)3);
        DhtWire.NodeContact other=new DhtWire.NodeContact(DhtId.fromIdentityPublicKey(Crypto.ed25519Public(otherSecret)),
            Crypto.x25519Public(otherSecret),new byte[]{(byte)192,0,2,9},50000);
        String values=FakeWire.values(other.node().bytes(),other.handshakeKey(),new InetSocketAddress(InetAddress.getByAddress(other.ipv4()),50000));
        // QR の試みを 15 秒前に始めたことにする（あきらめるのは 15 秒）。QR の 1 通目は 3 回だけ。
        // The QR attempt is treated as started 15 seconds earlier (it gives up at 15 seconds). The QR sends the first message only 3 times.
        rig.at(-15);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(other.node().bytes(),other.handshakeKey(),other.ipv4(),other.port()));
        DhtWire.Message ask=null;
        for(int t=1;t<10&&ask==null;t++) {
            rig.step(t);
            answerProbes(rig);
            for(int i=0;i<rig.wire.sent.size();i++) {
                DhtWire.Message m=DhtWire.parse(rig.wire.sent.get(i));
                if(m.op()==DhtWire.Op.FIND_NODE) {
                    ask=m;
                }
            }
        }
        assertNotNull("探しものが始まっている",ask);
        assertTrue(rig.deliver(DhtWire.nodes(rig.group,ask.requestId(),ask.target(),ask.page(),true,List.of(other))));
        for(int t=10;t<=60;t++) {
            rig.step(t);
        }
        int abandoned=rig.wire.calls.indexOf("abandon:"+values);
        assertTrue("QR の試みをあきらめて落とした",abandoned>=0);
        assertEquals(1,rig.wire.count("abandon:"+values));
        assertFalse(rig.dht.contactPending(other.node().bytes()));
        long before=rig.wire.calls.subList(0,abandoned).stream().filter(("start:"+values)::equals).count();
        long after=rig.wire.calls.subList(abandoned,rig.wire.calls.size()).stream().filter(("start:"+values)::equals).count();
        assertTrue("落とす前に DHT も同じ値で始めていた（QR の 3 回より多い）",before>LanDht.TRY_OFFSET.length);
        assertTrue("落としたあと、DHT が次の予定で同じ値で始め直す",after>=1);
    }

    /**
     * DHT だけが止まる（fault）ときも、端点は生きているので、続いていた QR の試みの核の項目を落とす。
     * <p>
     * When only the DHT stops (fault), the endpoint is alive, so the core's entry of an ongoing QR attempt is dropped too.
     */
    @Test public void faultDropsTheCoreEntryOfAnOngoingQrAttempt() throws Exception {
        Rig rig=new Rig(LanDht.JITTER_MILLIS);
        byte[][] x=qrPeer(27);
        byte[] address={(byte)192,0,2,(byte)207};
        rig.at(0);
        assertEquals(LanDht.ContactStart.STARTED,rig.dht.startContact(x[0],x[1],address,50000));
        String values=FakeWire.values(x[0],x[1],new InetSocketAddress(InetAddress.getByAddress(address),50000));
        // 保存の相手を読む口が例外を出す。次の 1 歩で DHT だけが止まる。
        // The entry that reads the stored peer throws. The next step stops only the DHT.
        rig.storedThrows=true;
        rig.step(1);
        assertFalse(rig.dht.active());
        assertTrue(rig.logs.contains("DHT_FAILED"));
        assertEquals(1,rig.wire.count("abandon:"+values));
        assertFalse(rig.dht.contactPending(x[0]));
    }
}
