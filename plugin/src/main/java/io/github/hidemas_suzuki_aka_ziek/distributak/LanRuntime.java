// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.net.*;
import java.time.Clock;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.Future;
import java.util.function.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.UdpEndpoint;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncState;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.ExternalMarks;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;

/** 制御の順序をAndroidから切り離す保存・回線・待ち行列。 */
final class LanRuntime {
    interface Tasks extends AutoCloseable {
        void execute(Runnable task);
        void repeat(Runnable task);
        void repeatSync(Runnable task);
        void close();
    }
    interface Link {
        Inet4Address address();
        boolean same(Link other);
        UdpEndpoint.DatagramIo open(int port)throws Exception;
        /** この Wi-Fi の IPv4 のネットマスク長。分からないときは UNKNOWN_PREFIX（DHT は動かさない）。 */
        default int prefixLength(){return io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.LocalNetwork.UNKNOWN_PREFIX;}
    }
    static final class NetworkSnapshot {
        final Link link;final long revision;
        NetworkSnapshot(Link link,long revision){this.link=link;this.revision=revision;}
    }
    interface Network extends AutoCloseable {
        Link current();
        default NetworkSnapshot snapshot(){return new NetworkSnapshot(current(),0);}
        void close();
    }
    interface NetworkFactory {Network open(Runnable changed)throws Exception;}
    interface Pending {
        void commit()throws Exception;
        void abort()throws Exception;
    }
    interface Storage {
        int port();boolean erased();boolean erasing();
        void create(LanGroup group)throws Exception;
        LanGroup load(Clock clock)throws Exception;
        void save(LanGroup group)throws Exception;
        io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncSpill openSpill(LanGroup group)throws Exception;
        /**
         * 動いているグループの数で分けた退避を開く（9 章の 39 b）。既定は分けずに開く。
         * <p>
         * Opens the spill split by the number of running groups (chapter 9 item 39 b). By default it opens without splitting.
         * @param group そのグループ。The group.
         * @param share 動いているグループの数。The number of running groups.
         * @return 退避。The spill.
         * @throws Exception 開けないとき。When it cannot be opened.
         */
        default io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncSpill openSpill(LanGroup group,int share)throws Exception{return openSpill(group);}
        SyncState loadSync(LanGroup group)throws Exception;
        void saveSync(LanGroup group,SyncState snapshot)throws Exception;
        default byte[] loadSyncEncoded(LanGroup group)throws Exception{return loadSync(group).encode();}
        default void saveSyncEncoded(LanGroup group,SyncState snapshot,byte[] encoded)throws Exception{saveSync(group,snapshot);}
        ExternalMarks loadExternal(LanGroup group)throws Exception;
        void saveExternal(LanGroup group,ExternalMarks marks)throws Exception;
        Pending stage(LanGroup group)throws Exception;
        void acceptJoined(Future<?> joined,Pending pending)throws Exception;
        default io.github.hidemas_suzuki_aka_ziek.distributak.core.CorePersistenceCoordinator.PersistenceHooks persistenceHooks(LanGroup group){
            throw new UnsupportedOperationException("管理保存の口がありません");
        }
        default void saveDirectory(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.MemberDirectory directory,java.util.Map<String,String> labels)throws Exception{
            throw new UnsupportedOperationException("名簿保存の口がありません");
        }
        default void prepareNetwork(LanGroup group)throws Exception{}
        default void saveMembership(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecordStore.Snapshot snapshot,byte[] secret)throws Exception{
            throw new UnsupportedOperationException("付与の保存の口がありません");
        }
        default boolean largeState(){return false;}
        default boolean saveIssuedRenewal(LanGroup group,byte[] peerId,byte[] certificate)throws Exception {
            throw new UnsupportedOperationException("発行済み更新の保存の口がありません");
        }
        default boolean saveLocalRenewal(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords.Record certificate)throws Exception {
            throw new UnsupportedOperationException("更新の保存の口がありません");
        }
        default boolean savePeer(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords.Record certificate,InetSocketAddress address)throws Exception {
            throw new UnsupportedOperationException("相手の保存の口がありません");
        }
        default void acceptRejoined(Future<?> future,LanGroup previous,LanGroup candidate,Pending pending)throws Exception {
            throw new UnsupportedOperationException("入り直しの保存の口がありません");
        }
        /** DHT に出す記録の次の版を予約して保存する（04 の 8.3）。失敗や上限では例外。 */
        default long reserveDhtVersion(LanGroup group)throws Exception {
            throw new UnsupportedOperationException("DHT の版の保存の口がありません");
        }
        void setPort(int port,LanGroup group)throws Exception;
        /** もう片方のグループの枠がこのポートを使っているか（04 §8.4・9 章の 39 c）。既定は false。 Whether the other group's slot uses this port (04 §8.4, chapter 9 item 39 c). False by default. */
        default boolean portTaken(int port)throws Exception{return false;}
        /**
         * この枠の「位置を送る／送らない」の選択を読む（04 §8.4・9 章の 43）。既定は送る。
         * <p>
         * Reads this slot's "send / do not send the position" choice (04 §8.4, chapter 9 item 43). Sends by default.
         * @return 読んだ結果。The result.
         */
        default PositionChoice.Reading loadPosition(){return PositionChoice.Reading.SEND;}
        /**
         * この枠の「位置を送る／送らない」の選択を保存する（04 §8.4・9 章の 43）。既定は保存の口が無いので断る。
         * <p>
         * Saves this slot's "send / do not send the position" choice (04 §8.4, chapter 9 item 43). By default there is no storage, so it refuses.
         * @param send 送るなら true。True to send.
         */
        default void savePosition(boolean send)throws Exception{throw new UnsupportedOperationException("位置の選択の保存の口がありません");}
    }
    interface Stores {
        Storage open()throws Exception;
        Storage erase(Runnable stop,Runnable wipe)throws Exception;
    }
    final Stores stores;
    final NetworkFactory network;
    final Tasks worker;
    final Consumer<Runnable> main;
    final Consumer<String> log;
    final Runnable selfCheck;
    final Clock clock;
    final LongSupplier nanos;
    final SecureRandom random;
    interface Qr {byte[] encode(io.github.hidemas_suzuki_aka_ziek.distributak.core.Invitation invitation,int size)throws Exception;}
    final Qr qr;
    final CotPort cot;
    final SyncLimits syncLimits;
    /**
     * 動いているグループの数（メモリの上限を分ける数。9 章の 39 b）。製品は LanGroups の数を、試験は決まった数を渡す。既定は 1。
     * <p>
     * The number of running groups (the divisor for memory limits; chapter 9 item 39 b). The product passes LanGroups' count; tests pass a fixed one. Defaults to 1.
     */
    final IntSupplier groupShare;
    /** DHT の公開のばらつき（0〜5 分）を引く乱数。製品は random と同じものを渡す（試験だけが決まった値を渡す）。 */
    final Random dhtJitter;
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random){
        this(stores,network,worker,main,log,selfCheck,clock,nanos,random,InvitationQr::encode);
    }
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random,Qr qr){
        this(stores,network,worker,main,log,selfCheck,clock,nanos,random,qr,CotPort.NONE);
    }
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random,Qr qr,CotPort cot){
        this(stores,network,worker,main,log,selfCheck,clock,nanos,random,qr,cot,SyncLimits.DEFAULT);
    }
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random,Qr qr,CotPort cot,SyncLimits syncLimits){
        this(stores,network,worker,main,log,selfCheck,clock,nanos,random,qr,cot,syncLimits,random);
    }
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random,Qr qr,CotPort cot,SyncLimits syncLimits,Random dhtJitter){
        this(stores,network,worker,main,log,selfCheck,clock,nanos,random,qr,cot,syncLimits,dhtJitter,()->1);
    }
    LanRuntime(Stores stores,NetworkFactory network,Tasks worker,Consumer<Runnable> main,Consumer<String> log,
               Runnable selfCheck,Clock clock,LongSupplier nanos,SecureRandom random,Qr qr,CotPort cot,SyncLimits syncLimits,Random dhtJitter,
               IntSupplier groupShare){
        this.groupShare=Objects.requireNonNull(groupShare);
        this.dhtJitter=Objects.requireNonNull(dhtJitter);
        this.syncLimits=syncLimits;
        this.cot=cot;
        this.qr=qr;this.stores=stores;this.network=network;this.worker=worker;this.main=main;this.log=log;
        this.selfCheck=selfCheck;this.clock=clock;this.nanos=nanos;this.random=random;
    }
    long millis(){return nanos.getAsLong()/1_000_000L;}
}
