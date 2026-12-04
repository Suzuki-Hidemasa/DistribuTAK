// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SessionManager;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * DTAK-26 の案 (1) の予定（{@link RejoinStart}）の試験。始める相手は、その入り直しで発行した証明書の身元・握手の鍵と、
 * 求めの送り元の番地だけであること、時間は核の 5 秒・90 秒に合わせること、核が断ったらやめることを確かめる。
 * <p>
 * Tests for the DTAK-26 option (1) plan ({@link RejoinStart}). Checks that the only target is the identity and handshake key
 * of the certificate issued in that rejoin and the request's source address, that timing follows the core's 5 seconds and
 * 90 seconds, and that the plan stops when the core refuses.
 */
public class RejoinStartTest {
    static final long T0=1_000_000_000_000L; // 発行の時刻（単調時計） / Issue time (monotonic clock)
    static final long RETRY=SessionManager.RETRY_NANOS,ATTEMPT=SessionManager.ATTEMPT_NANOS;
    static final InetSocketAddress ADDRESS=new InetSocketAddress("192.0.2.7",50000);

    static byte[] key(int value){byte[] out=new byte[32];Arrays.fill(out,(byte)value);return out;}

    /**
     * 送った引数を写して覚える口。
     * <p>
     * An entry point that records copies of the arguments it was given.
     */
    static final class Recorder implements RejoinStart.Starter {
        final List<byte[]> peers=new ArrayList<>(),keys=new ArrayList<>();final List<InetSocketAddress> addresses=new ArrayList<>();
        RuntimeException failure;
        @Override public void start(byte[] peer,byte[] handshake,InetSocketAddress address){
            peers.add(peer.clone());keys.add(handshake.clone());addresses.add(address);
            if(failure!=null)throw failure;
        }
    }

    /**
     * 渡した配列は、呼び出しのあとも消さない。核は握手の検査のために、渡された配列をそのまま持ち続けるため
     * （消すと 2 通目の照合が必ず断られる）。
     * <p>
     * The arrays handed over are not wiped after the call, because the core keeps the given arrays as they are for the
     * handshake check (wiping them makes the second message's check always refuse).
     */
    @Test public void handedArraysStayIntactAfterTheCall(){
        List<byte[]> held=new ArrayList<>();
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){
            assertTrue(plan.poll(T0+RETRY,(peer,handshake,address)->{held.add(peer);held.add(handshake);}));
            assertArrayEquals(Crypto.blake2s(key(1)),held.get(0));
            assertArrayEquals(key(2),held.get(1));
        }
    }

    /**
     * 入り直しでないとき・発行した身元が求めた身元と違うとき・鍵の長さが違うときは、予定を作らない。
     * <p>
     * No plan is made when it is not a rejoin, when the issued identity differs from the identity that asked, or when a key length is wrong.
     */
    @Test public void onlyTheRejoiningIdentityGetsAPlan(){
        assertNull(RejoinStart.issued(null,key(1),key(2),ADDRESS,T0));
        assertNull(RejoinStart.issued(key(1),key(3),key(2),ADDRESS,T0));
        assertNull(RejoinStart.issued(key(1),key(1),new byte[31],ADDRESS,T0));
        assertNull(RejoinStart.issued(key(1),key(1),key(2),null,T0));
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){assertNotNull(plan);}
    }

    /**
     * 送る先は、発行した身元の番号・発行した握手の鍵・求めの送り元の番地だけ。
     * <p>
     * The only destination is the node ID of the issued identity, the issued handshake key, and the request's source address.
     */
    @Test public void startsOnlyTheIssuedKeyAtTheRequestAddress(){
        var recorder=new Recorder();
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){
            assertTrue(plan.poll(T0+RETRY,recorder));
            assertEquals(1,recorder.peers.size());
            assertArrayEquals(Crypto.blake2s(key(1)),recorder.peers.get(0));
            assertArrayEquals(key(2),recorder.keys.get(0));
            assertEquals(ADDRESS,recorder.addresses.get(0));
        }
    }

    /**
     * 最初は発行から 5 秒後、そのあと 5 秒ごと。発行から 90 秒で終わる。時計が戻ったら終わる。
     * <p>
     * The first send is 5 seconds after issuance, then every 5 seconds. It ends 90 seconds after issuance, or when the clock goes back.
     */
    @Test public void followsCoreRetryAndAttemptWindows(){
        var recorder=new Recorder();
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){
            // 発行の直後は送らない（メンバーはまだ新しい口を開けていない）。
            // Nothing is sent right after issuance (the member has not opened its new endpoint yet).
            assertTrue(plan.poll(T0,recorder));assertTrue(plan.poll(T0+RETRY-1,recorder));
            assertEquals(0,recorder.peers.size());assertFalse(plan.sent());
            assertTrue(plan.poll(T0+RETRY,recorder));assertEquals(1,recorder.peers.size());assertTrue(plan.sent());
            // 5 秒たつまで送り直さない。
            // No resend until 5 seconds have passed.
            assertTrue(plan.poll(T0+2*RETRY-1,recorder));assertEquals(1,recorder.peers.size());
            assertTrue(plan.poll(T0+2*RETRY,recorder));assertEquals(2,recorder.peers.size());
            // 90 秒で終わる。
            // It ends at 90 seconds.
            assertTrue(plan.poll(T0+ATTEMPT-1,recorder));assertEquals(3,recorder.peers.size());
            assertFalse(plan.poll(T0+ATTEMPT,recorder));assertEquals(3,recorder.peers.size());
        }
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){
            assertFalse(plan.poll(T0-1,recorder));
        }
    }

    /**
     * 核が断ったら（{@link SecurityException}）やめる。待ちや宛先の都合の例外では、次の番に送り直す。
     * <p>
     * The plan stops when the core refuses ({@link SecurityException}). With waiting or destination exceptions it resends at the next turn.
     */
    @Test public void stopsOnRefusalAndRetriesOtherFailures(){
        var recorder=new Recorder();recorder.failure=new IllegalStateException("wait");
        try(var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0)){
            assertTrue(plan.poll(T0+RETRY,recorder));
            assertTrue(plan.poll(T0+2*RETRY,recorder));assertEquals(2,recorder.peers.size());
            recorder.failure=new SecurityException("refused");
            assertFalse(plan.poll(T0+3*RETRY,recorder));assertEquals(3,recorder.peers.size());
        }
    }

    /**
     * 閉じたあとは送らない。
     * <p>
     * Nothing is sent after close.
     */
    @Test public void closedPlanDoesNotSend(){
        var recorder=new Recorder();
        var plan=RejoinStart.issued(key(1),key(1),key(2),ADDRESS,T0);plan.close();
        assertFalse(plan.poll(T0+RETRY,recorder));assertEquals(0,recorder.peers.size());
    }
}
