// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SessionManager;
import java.net.InetSocketAddress;
import java.util.Objects;

/**
 * 入り直しの返事のあとに、管理者から握手を始める予定（DTAK-26 の案 (1)、04 §4.4）。
 * 管理者が、その入り直しでその場で発行した証明書の握手の鍵と、入り直しの求めの送り元の番地にだけ、
 * 既存の発見の口（{@code UdpEndpoint.startDiscoveredIfPermitted}）で 1 通目を送る。
 * 最初の 1 通目は発行から 5 秒後（メンバーが新しい口を開けるのを待つ）、そのあと 5 秒ごと、発行から 90 秒までにする。
 * 値は {@link SessionManager#RETRY_NANOS} と {@link SessionManager#ATTEMPT_NANOS} をそのまま使い、新しい値は作らない。
 * 握手の鍵と番地はメモリにだけ持ち、保存しない。相手の表にも覚えさせない（核の未確認の宛先の道を通る）。
 * <p>
 * The plan for the administrator to start a handshake after a rejoin reply (DTAK-26 option (1), 04 §4.4).
 * The administrator sends a first message through the existing discovery entry point
 * ({@code UdpEndpoint.startDiscoveredIfPermitted}) only to the handshake key of the certificate it has just issued
 * in that rejoin, and only to the source address of the rejoin request.
 * The first message goes 5 seconds after issuance (waiting for the member to open its new endpoint), then every
 * 5 seconds, until 90 seconds after issuance. The values are {@link SessionManager#RETRY_NANOS} and
 * {@link SessionManager#ATTEMPT_NANOS} as they are; no new values are made.
 * The handshake key and the address are kept only in memory and never saved. They are not added to the peer table
 * either (the core's unconfirmed destination path is used).
 */
final class RejoinStart implements AutoCloseable {
    /**
     * 1 通目を送る口。製品では {@code UdpEndpoint.startDiscoveredIfPermitted} を渡す。
     * <p>
     * The entry point that sends the first message. The product passes {@code UdpEndpoint.startDiscoveredIfPermitted}.
     */
    interface Starter {
        /**
         * 1 通目を送る。引数の配列は呼び出しごとの写しで、呼び出しのあとも消さない（核が握手の検査に使い続けるため）。
         * <p>
         * Sends the first message. The argument arrays are per-call copies and are not wiped after the call (the core keeps using them for the handshake check).
         *
         * @param peer 相手の番号。The peer's node ID.
         * @param handshake 相手の握手の公開鍵。The peer's handshake public key.
         * @param address 相手の番地。The peer's address.
         */
        void start(byte[] peer,byte[] handshake,InetSocketAddress address);
    }

    private final byte[] peer,handshake;
    private final InetSocketAddress address;
    private final long issued;
    private long last;
    private boolean sent,closed;

    private RejoinStart(byte[] peer,byte[] handshake,InetSocketAddress address,long issued){
        this.peer=peer;this.handshake=handshake;this.address=address;this.issued=issued;
    }

    /**
     * 入り直しで発行した証明書から予定を作る。発行した身元が入り直しを求めた身元と違うとき、
     * 入り直しでない（求めた身元がない）とき、鍵の長さが違うときは作らない。
     * <p>
     * Makes the plan from the certificate issued in a rejoin. It is not made when the issued identity differs from
     * the identity that asked to rejoin, when it is not a rejoin (no expected identity), or when the key length is wrong.
     *
     * @param expectedIdentity 入り直しを求めた身元の鍵。新しく入るときは null。The identity key that asked to rejoin; null for a new join.
     * @param identity 発行した証明書の身元の鍵。The identity key of the issued certificate.
     * @param handshake 発行した証明書の握手の鍵。The handshake key of the issued certificate.
     * @param address 入り直しの求めの送り元の番地。The source address of the rejoin request.
     * @param now 単調時計の今（ナノ秒）。The current monotonic time in nanoseconds.
     * @return 予定。作らないときは null。The plan, or null when none is made.
     */
    static RejoinStart issued(byte[] expectedIdentity,byte[] identity,byte[] handshake,InetSocketAddress address,long now){
        if(expectedIdentity==null||identity==null||handshake==null||address==null)return null;
        if(expectedIdentity.length!=32||identity.length!=32||handshake.length!=32)return null;
        if(!Crypto.equal(expectedIdentity,identity))return null;
        return new RejoinStart(Crypto.blake2s(identity),handshake.clone(),Objects.requireNonNull(address),now);
    }

    /**
     * 相手の番号の写し。
     * <p>
     * A copy of the peer's node ID.
     *
     * @return 相手の番号。The peer's node ID.
     */
    byte[] peer(){return peer.clone();}

    /**
     * 1 通目をもう送ったか。
     * <p>
     * Whether a first message has already been sent.
     *
     * @return 送ったら true。True once sent.
     */
    boolean sent(){return sent;}

    /**
     * 予定の時間が過ぎたか。単調時計が戻ったときも過ぎたとする。
     * <p>
     * Whether the planned time has passed. A monotonic clock that went backwards also counts as passed.
     *
     * @param now 単調時計の今（ナノ秒）。The current monotonic time in nanoseconds.
     * @return 過ぎたら true。True when passed.
     */
    boolean expired(long now){return closed||now<issued||now-issued>=SessionManager.ATTEMPT_NANOS;}

    /**
     * 今 1 通目を送る番か。発行から 5 秒たっていて、前に送ってから 5 秒たっているときだけ。
     * <p>
     * Whether a first message is due now: only when 5 seconds have passed since issuance and since the last send.
     *
     * @param now 単調時計の今（ナノ秒）。The current monotonic time in nanoseconds.
     * @return 送る番なら true。True when due.
     */
    boolean due(long now){
        return !expired(now)&&now-issued>=SessionManager.RETRY_NANOS&&(!sent||now-last>=SessionManager.RETRY_NANOS);
    }

    /**
     * 番なら 1 通目を送る。核が断った（{@link SecurityException}）ときと、時間が過ぎたときは、予定を続けない。
     * 核の待ちや宛先の都合（{@link IllegalStateException} などの例外）は、次の番にもう一度試す。例外の文は外へ出さない。
     * <p>
     * Sends a first message when due. When the core refuses ({@link SecurityException}) or the time has passed,
     * the plan does not continue. Waiting in the core or destination issues (exceptions such as
     * {@link IllegalStateException}) are tried again at the next turn. Exception texts are not passed on.
     *
     * @param now 単調時計の今（ナノ秒）。The current monotonic time in nanoseconds.
     * @param starter 1 通目を送る口。The entry point that sends the first message.
     * @return 予定を続けるなら true。True when the plan continues.
     */
    boolean poll(long now,Starter starter){
        if(expired(now))return false;
        if(!due(now))return true;
        sent=true;last=now;
        // 渡した写しは消さない。核は握手の検査（2 通目の身元と鍵の照合）のために、渡された配列をそのまま持ち続ける。
        // 消すと 2 通目の照合が 0 の配列と比べることになり、必ず断られる。番号と公開鍵は秘密ではない。
        // Do not wipe the copies handed over. The core keeps the given arrays as they are for the handshake check
        // (matching the identity and key of the second message). Wiping them makes that check compare against zeros, so it always refuses.
        // The node ID and the public key are not secrets.
        try{starter.start(peer.clone(),handshake.clone(),address);return true;}
        catch(SecurityException refused){return false;}
        catch(RuntimeException waiting){return true;}
    }

    /**
     * 予定をやめ、メモリの鍵と番号を消す。
     * <p>
     * Ends the plan and wipes the key and node ID in memory.
     */
    @Override public void close(){closed=true;Crypto.wipe(peer);Crypto.wipe(handshake);}
}
