// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.SessionManagerTest.Node;
import java.time.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * DTAK-35: 端末の壁時計が戻ったまま、セッションの管理（SessionManager）を作り直したときの動きを固定する。
 * 製品では LanController がネットワークの開き直しのたびに SessionManager を作り直す。直す前は、握手の時刻の記録（lastTimestamp）が
 * 新しい管理で空から始まり、作り直さなかった相手の TimestampReplayGuard が、前に受けた 1 通目の時刻より古いとして断り続けた。
 * 直したあとは、前の管理の最後の時刻を新しい管理へ渡し（メモリだけ）、新しい 1 通目の時刻をそれより後にする。
 * 引き継がない新しい管理（アプリの再起動のあとと同じ）は、今までどおり断られる。相手の守りは緩めない。
 * <p>
 * DTAK-35: Pins the behaviour when a session manager (SessionManager) is recreated while the device wall clock is behind.
 * In the product, LanController recreates the SessionManager every time the network is reopened. Before the fix, the record of
 * handshake timestamps (lastTimestamp) started empty in the new manager, and the TimestampReplayGuard of the peer that did not
 * recreate kept refusing first messages as older than the one it accepted before.
 * After the fix, the last timestamp of the previous manager is passed to the new manager (in memory only), and new first-message
 * timestamps come after it. A new manager without carry-over (the same as after an app restart) is refused as before.
 * The peer's guard is not loosened.
 */
class ClockRewindRehandshakeTest {
    final SessionManagerTest f=new SessionManagerTest();

    /**
     * 共有の試験の時計から rewindMillis だけ遅れた壁時計。単調な時計（ticker）は戻さない。
     * <p>
     * A wall clock that lags the shared test clock by rewindMillis. The monotonic clock (ticker) is not rewound.
     */
    Clock behind(long rewindMillis) {
        return new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(f.time.millis-rewindMillis); }
        };
    }

    /**
     * a を閉じ、同じ証明書・握手の秘密で、遅れた壁時計の新しい管理を作る（製品の作り直しと同じ材料）。
     * 前の管理の最後の時刻を、閉じたあとに読んで渡す（製品の LanGroup.sessions と同じ）。
     * AdminState は共有の時計のまま（証明書の期限の検査を、この試験の対象から外すため）。
     * <p>
     * Closes a and creates a new manager with the same certificate and handshake secret and a lagging wall clock
     * (the same materials as the product recreation). The last timestamp of the previous manager is read after close
     * and passed on (the same as the product LanGroup.sessions). The AdminState keeps the shared clock (to keep
     * certificate validity checks out of this test's scope).
     */
    SessionManager rebuild(Node a,Node b,long rewindMillis) {
        a.sessions.close();
        return rebuild(a,b,rewindMillis,a.sessions.lastTimestamp());
    }

    /**
     * 渡した時刻を引き継いで、遅れた壁時計の新しい管理を作る。previous が null なら引き継がない。
     * <p>
     * Creates a new manager with a lagging wall clock, carrying over the given timestamp. No carry-over if previous is null.
     */
    SessionManager rebuild(Node a,Node b,long rewindMillis,Instant previous) {
        var rebuilt=new SessionManager(a.state,a.cert,a.secret,f.psk,0,behind(rewindMillis),()->f.time.nanos,256,previous);
        rebuilt.rememberPeer(b.cert);return rebuilt;
    }

    /**
     * 相手が「時刻が古いか同じ」で 1 通目を断ったことを確かめる。
     * <p>
     * Checks that the peer refused the first message as "timestamp old or same".
     */
    static void refusedAsStale(Node receiver,byte[] first) {
        var failure=assertThrows(SecurityException.class,()->receiver.sessions.receive(first));
        Throwable cause=failure;
        while(cause.getCause()!=null) { cause=cause.getCause(); }
        assertEquals("時刻が古いか同じです",cause.getMessage());
    }

    /**
     * 渡した 1 通目で握手を最後まで進め、両方で成立したことを確かめる。
     * <p>
     * Completes the handshake from the given first message and checks it is established on both sides.
     */
    static void finish(SessionManager initiator,byte[] initiatorId,SessionManager responder,byte[] responderId,byte[] first) {
        var second=responder.receive(first).outbound().get(0);
        var confirmation=initiator.receive(second.packet()).outbound().get(0);
        responder.receive(confirmation.packet());
        assertTrue(initiator.isEstablished(responderId));assertTrue(responder.isEstablished(initiatorId));
    }

    /**
     * 対照: 壁時計が進んでいれば、作り直した管理の 1 通目はすぐに受け入れられる。
     * <p>
     * Control: if the wall clock has advanced, the first message of the recreated manager is accepted at once.
     */
    @Test void recreatedManagerWithAdvancedClockConnectsAtOnce() {
        try(var a=f.new Node(1);var b=f.new Node(2)) {
            f.connect(a,b);f.time.advance(10);
            try(var a2=rebuild(a,b,0)) {
                finish(a2,a.id,b.sessions,b.id,a2.start(b.id).packet());
            }
        }
    }

    /**
     * 引き継がない新しい管理（アプリの再起動のあとと同じ）は、壁時計が前の 1 通目の時刻以前なら、今までどおり断られる。
     * 相手のリプレイの守りを緩めていないことと、引き継ぎがメモリだけであることを固定する。
     * <p>
     * A new manager without carry-over (the same as after an app restart) is refused as before while the wall clock is at or before
     * the previous first-message timestamp. This pins that the peer's replay guard is not loosened and the carry-over is memory only.
     */
    @Test void freshManagerWithoutCarryOverIsStillRefused() {
        try(var a=f.new Node(1);var b=f.new Node(2)) {
            f.connect(a,b);f.time.advance(10);a.sessions.close();
            try(var a2=rebuild(a,b,30_000,null)) {
                refusedAsStale(b,a2.start(b.id).packet());
            }
        }
    }

    /**
     * 直したあと: 壁時計が前に受け入れられた 1 通目の時刻以前に戻ったまま作り直しても、引き継いだ時刻より後の 1 通目なので、
     * 相手はすぐに受け入れてつながる。
     * <p>
     * After the fix: even when recreated while the wall clock is at or before the previously accepted first-message timestamp,
     * the first message is after the carried-over timestamp, so the peer accepts it at once and the session connects.
     */
    @Test void recreatedManagerBehindTheClockConnectsAtOnce() {
        try(var a=f.new Node(1);var b=f.new Node(2)) {
            f.connect(a,b);f.time.advance(10);
            // 10 秒進んだあと、a の壁時計を 30 秒戻す（前の 1 通目より 20 秒前）。
            // After advancing 10 seconds, the wall clock of a goes back 30 seconds (20 seconds before the previous first message).
            try(var a2=rebuild(a,b,30_000)) {
                // 直したら変わる: 直す前は「時刻が古い」で断られた。
                // Changes after a fix: before the fix it was refused as stale.
                finish(a2,a.id,b.sessions,b.id,a2.start(b.id).packet());
            }
        }
    }

    /**
     * 同時開始の勝ち側（握手の公開鍵が小さい側）が遅れた時計で作り直しても、1 通目が受け入れられるので、すぐにつながる。
     * 直す前は、自分の 1 通目が断られ続け、相手の 1 通目も規則どおり捨てて、90 秒以上つながらなかった。
     * <p>
     * When the simultaneous-start winner (the side with the smaller handshake public key) is recreated with a lagging clock,
     * its first message is accepted, so it connects at once. Before the fix, its own first message kept being refused and it
     * also dropped the peer's first message by the rule, staying disconnected for 90 seconds or more.
     */
    @Test void winnerBehindTheClockConnectsAtOnce() {
        try(var n1=f.new Node(1);var n2=f.new Node(2)) {
            Node winner=low(n1,n2);
            Node loser=winner==n1?n2:n1;
            // 勝ち側が前に 1 通目を送り、負け側が時刻を覚える。
            // The winner sent a first message before, and the loser remembers its timestamp.
            f.connect(winner,loser);f.time.advance(10);
            try(var w2=rebuild(winner,loser,600_000)) {
                // 直したら変わる: 直す前は「時刻が古い」で断られた。
                // Changes after a fix: before the fix it was refused as stale.
                finish(w2,winner.id,loser.sessions,loser.id,w2.start(loser.id).packet());
            }
        }
    }

    /**
     * 同時開始の勝ち側が遅れた時計で作り直し、両方が同時に 1 通目を出しても、すぐにつながる。勝ち側は規則どおり相手の 1 通目を
     * 捨てるので、自分の 1 通目が受け入れられることだけが頼りになる。引き継がない場合は次の試験で確かめる。
     * <p>
     * When the simultaneous-start winner is recreated with a lagging clock and both sides send a first message at the same time,
     * it connects at once. The winner drops the peer's first message by the rule, so it relies only on its own first message being
     * accepted. The case without carry-over is checked by the next test.
     */
    @Test void winnerBehindTheClockConnectsAtOnceWhenBothStart() {
        bothStart(true);
    }
    /**
     * 引き継がない勝ち側（アプリの再起動のあとと同じ）は、両方が同時に 1 通目を出すと、相手に自分の 1 通目を断られる。
     * 相手の守りと同時開始の決まりを緩めていないことを固定する。
     * <p>
     * A winner without carry-over (the same as after an app restart) has its first message refused by the peer when both sides send a
     * first message at the same time. This pins that the peer's guard and the simultaneous-start rule are not loosened.
     */
    @Test void freshWinnerBehindTheClockIsRefusedWhenBothStart() {
        bothStart(false);
    }

    /**
     * 勝ち側を遅れた時計で作り直し、両方が同時に 1 通目を出す。勝ち側は相手の 1 通目を捨てる。carry が true なら前の時刻を
     * 引き継いでつながり、false なら（アプリの再起動のあとと同じ）相手が勝ち側の 1 通目を断る。
     * <p>
     * Recreates the winner with a lagging clock and both sides send a first message at the same time. The winner drops the peer's first
     * message. If carry is true the previous timestamp is carried over and it connects; if false (the same as after an app restart) the
     * peer refuses the winner's first message.
     *
     * @param carry 前の時刻を引き継ぐなら true。True to carry over the previous timestamp.
     */
    void bothStart(boolean carry) {
        try(var n1=f.new Node(1);var n2=f.new Node(2)) {
            Node winner=low(n1,n2);
            Node loser=winner==n1?n2:n1;
            f.connect(winner,loser);f.time.advance(10);
            winner.sessions.close();
            try(var w2=rebuild(winner,loser,600_000,carry?winner.sessions.lastTimestamp():null)) {
                byte[] wf=w2.start(loser.id).packet(),lf=loser.sessions.start(winner.id).packet();
                // 勝ち側は規則どおり相手の 1 通目を捨てる。 / The winner drops the peer's first message by the rule.
                assertTrue(w2.receive(lf).outbound().isEmpty());
                if(carry)finish(w2,winner.id,loser.sessions,loser.id,wf);
                else refusedAsStale(loser,wf);
            }
        }
    }

    /**
     * 握手をしないまま続けて 2 回作り直しても、引き継いだ時刻は落ちない。2 回目の管理の 1 通目も受け入れられる。
     * <p>
     * Even when recreated twice in a row without a handshake, the carried-over timestamp is not lost. The first message of
     * the second manager is accepted too.
     */
    @Test void twoRecreationsWithoutHandshakeKeepTheCarriedTimestamp() {
        try(var a=f.new Node(1);var b=f.new Node(2)) {
            f.connect(a,b);f.time.advance(10);
            Instant before=a.sessions.lastTimestamp();
            assertNotNull(before);
            var a2=rebuild(a,b,600_000);
            a2.close();
            // 握手をしていない管理は、引き継いだ時刻をそのまま返す。
            // A manager that has not handshaken returns the carried-over timestamp as is.
            assertEquals(before,a2.lastTimestamp());
            try(var a3=rebuild(a,b,600_000,a2.lastTimestamp())) {
                finish(a3,a.id,b.sessions,b.id,a3.start(b.id).packet());
                assertTrue(a3.lastTimestamp().isAfter(before));
            }
        }
    }

    /**
     * 引き継いだ時刻は下限としてだけ働く。壁時計が先なら壁時計の時刻を使い、引き継いだ時刻 + 1 には寄せない。
     * <p>
     * The carried-over timestamp works only as a lower bound. If the wall clock is ahead, the wall-clock time is used rather than
     * the carried-over timestamp plus one.
     */
    @Test void carriedTimestampIsOnlyALowerBound() {
        try(var a=f.new Node(1);var b=f.new Node(2)) {
            Instant old=Instant.ofEpochMilli(f.time.millis-60_000);
            try(var a2=rebuild(a,b,0,old)) {
                a2.start(b.id);
                assertEquals(Instant.ofEpochMilli(f.time.millis),a2.lastTimestamp());
            }
            Instant ahead=Instant.ofEpochMilli(f.time.millis+60_000);
            try(var a3=rebuild(a,b,0,ahead)) {
                a3.start(b.id);
                assertEquals(ahead.plusNanos(1),a3.lastTimestamp());
            }
        }
    }

    /**
     * 負け側が遅れた時計で作り直したときも、引き継いだ時刻のおかげで自分の 1 通目が受け入れられる。
     * <p>
     * When the loser is recreated with a lagging clock, its own first message is accepted thanks to the carried-over timestamp.
     */
    @Test void loserBehindTheClockConnects() {
        try(var n1=f.new Node(1);var n2=f.new Node(2)) {
            Node winner=low(n1,n2);
            Node loser=winner==n1?n2:n1;
            f.connect(loser,winner);f.time.advance(10);
            try(var l2=rebuild(loser,winner,600_000)) {
                // 直したら変わる: 直す前は「時刻が古い」で断られた。
                // Changes after a fix: before the fix it was refused as stale.
                finish(l2,loser.id,winner.sessions,winner.id,l2.start(winner.id).packet());
            }
        }
    }

    static Node low(Node a,Node b) {
        return AdminRecords.compareBytes(Crypto.x25519Public(a.secret),Crypto.x25519Public(b.secret))<0 ? a : b;
    }
}
