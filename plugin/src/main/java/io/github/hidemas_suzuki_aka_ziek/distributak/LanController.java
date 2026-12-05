// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.net.*;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.RevocationUnion;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.AdminStateTrust;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtId;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtWire;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DiscoveryRecord;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtStore;

/** 状態と秘密は作業スレッドで所有し、UIには公開情報だけを渡す。 */
final class LanController implements AutoCloseable {
    static final String TAG="DistribuTAK";
    // 診断と更新間隔の測定後に値を決める（ADR0030答え168(9)）。
    static final long MINIMUM_COT_INTERVAL_NANOS=10_000_000_000L;
    interface Ui {
        void render(Status status);void qr(byte[] pixels);void hideSensitive();
        long screenEpoch();boolean foreground();
        default void confirmUnknown(Object token,int count){}
        default void hideManagementConfirmation(){}
        default void confirmManagement(Object token,String title,String text){}
        default void namingWait(Object token){}
        default void inputLabel(Object token){}
        default void chooseManagement(Object token,String title,List<NamedChoice> choices){}
        /**
         * 管理者の鍵の控えの QR を、注意の文と一緒に秘密の窓へ出す（04 §8.1）。画素は受け取った側が消す。
         * <p>
         * Shows the administrator key backup QR code with the notices in a secure window (04 §8.1). The receiver wipes the pixels.
         *
         * @param pixels QR の画素。The QR pixels.
         */
        default void adminBackupQr(byte[] pixels){Crypto.wipe(pixels);}
        /**
         * メンバーを探す QR を出す（04 §5.2）。秘密は入らないので 60 秒では消さない。画素は受け取った側が消す。
         * <p>
         * Shows the peer discovery QR code (04 §5.2). It holds no secret, so it is not cleared after 60 seconds. The receiver wipes the pixels.
         *
         * @param pixels QR の画素。The QR pixels.
         */
        default void peerQr(byte[] pixels){Crypto.wipe(pixels);}
    }
    static final class Ticket {
        final long screen,network,revision;final LanRuntime.Link link;
        Ticket(long screen,long network,LanRuntime.NetworkSnapshot snapshot){this.screen=screen;this.network=network;this.link=snapshot.link;this.revision=snapshot.revision;}
    }
    private static final class Unavailable extends Exception {Unavailable(String fixed){super(fixed);}}
    // 手で入れたポートが、もう片方のグループと同じときの固定文（04 §8.4・9 章の 39 c）。
    // The fixed text when a manual port equals the other group's (04 §8.4, chapter 9 item 39 c).
    static final String PORT_TAKEN="もう片方のグループと違う番号を入れてください";
    // 位置を送るかの選択の固定文（04 §8.4・9 章の 43）。
    // Fixed texts for the position choice (04 §8.4, chapter 9 item 43).
    static final String POSITION_SENDING="自分の位置: このグループへ送る";
    static final String POSITION_QUIET="自分の位置: このグループへ送らない";
    static final String POSITION_ON="このグループへ自分の位置を送ります";
    static final String POSITION_OFF="このグループへ自分の位置を送りません";
    static final String POSITION_UNAVAILABLE="位置を送るかは、グループに入ってから選んでください";
    static final String POSITION_SAVE_FAILED="位置を送るかの選択を保存できません。前の選択のままです";
    // 2 つ目からのグループで自分の証明書が無効なときの固定文（04 §8.4）。そのグループは自分では消せない。
    // The fixed text when the own certificate is invalid in a second or later group (04 §8.4). That group cannot erase itself.
    static final String SLOT_CERTIFICATE_INVALID="自分の証明書が無効です。上の帯の「2 つ目のグループを消去」で外してください";
    private static final class Abandoned extends RuntimeException {}
    private static final class RenewalSaveFailure extends Exception {}
    static final class Status {
        final String text;final boolean ready,wifi,member,admin,busy,running,erased,erasing;final int port;
        final boolean rejoin,reinvite;
        int unknown;
        boolean operationsReady=true;
        boolean managementAdmin;
        // 管理者の鍵の控えを出せるか（自分が管理者のとき。04 §8.1）。
        // Whether the administrator key backup can be shown (when this device is an administrator, 04 §8.1).
        boolean backup;
        // 管理者の鍵の控えから戻せるか（すでにメンバーで、管理者でなく、管理の DHT が動いているとき。04 §8.1）。
        // Whether restoring from the administrator key backup is possible (a member that is not an administrator, with the management DHT running, 04 §8.1).
        boolean restore;
        // 段階 2 へ進むを押せるか（04 §8.1）。
        // Whether "proceed to stage 2" can be pressed (04 §8.1).
        boolean stageTwo;
        // メンバーを探す QR を出す・読むを押せるか（メンバーで、通信と DHT が動いているとき。04 §5.2）。
        // Whether the peer discovery QR code can be shown or read (a member with the endpoint and the DHT running, 04 §5.2).
        boolean peer;
        // 自分の位置をこのグループへ送るか・選ぶボタンを押せるか（9 章の 43）。
        // Whether the own position is sent to this group, and whether the choice button can be pressed (chapter 9 item 43).
        boolean position=true,positionChoice;
        /** 画面の「DHTを探し直す」ボタンを押せるか（DHT が動いているとき）。 */
        final boolean dht;
        Status(String text,boolean ready,boolean wifi,boolean member,boolean admin,boolean busy,boolean running,boolean erased,boolean erasing,int port,boolean rejoin,boolean reinvite){
            this(text,ready,wifi,member,admin,busy,running,erased,erasing,port,rejoin,reinvite,false);
        }
        Status(String text,boolean ready,boolean wifi,boolean member,boolean admin,boolean busy,boolean running,boolean erased,boolean erasing,int port,boolean rejoin,boolean reinvite,boolean dht){
            this.text=text;this.ready=ready;this.wifi=wifi;this.member=member;this.admin=admin;this.busy=busy;this.running=running;this.erased=erased;this.erasing=erasing;this.port=port;this.rejoin=rejoin;this.reinvite=reinvite;this.dht=dht;
        }
    }
    private final LanRuntime runtime;
    private final Ui ui;
    private final LanRuntime.Tasks worker;
    private final java.util.function.Consumer<Runnable> main;
    private final Clock clock;
    private final SecureRandom random;
    private final AtomicLong networkGeneration=new AtomicLong();
    private volatile LanRuntime.Link observed;
    private long observedRevision;
    private final AtomicLong generation=new AtomicLong();
    private volatile boolean stopped;
    private final AtomicBoolean mainFailed=new AtomicBoolean();
    private boolean mainFailurePublished;
    private LanRuntime.Storage store;
    // 位置を送るかの選択（9 章の 43）。保存から読んだ値。作業スレッドでだけ触る。
    // The position choice (chapter 9 item 43), as read from storage. Touched only on the worker.
    private PositionChoice.Reading position=PositionChoice.Reading.SEND;
    private LanRuntime.Network wifi;
    private LanRuntime.Link bound;
    private LanGroup group;
    private UdpEndpoint endpoint;
    /** 同じ Wi-Fi の IPv4 の LAN にいる同じグループの相手だけを見つける DHT。端点と同じ寿命（作業の列でだけ触る）。 */
    private LanDht dht;
    private CotSync sync;
    private final SyncInbox inbox=new SyncInbox();
    private final AtomicBoolean draining=new AtomicBoolean();
    private final CotSourceBuffer source=new CotSourceBuffer();
    private final CotImportStatus importStatus=new CotImportStatus();
    private final CotCaptureBaseline captureBaseline=new CotCaptureBaseline();
    private String captureStatus="";
    private volatile Set<String> syncReceived=Set.of();
    private boolean syncUidLimitReached;
    private boolean externalLimitReached;
    private ExternalMarks loadedExternal;
    private volatile ExternalMarks importExternal;
    private UdpEndpoint.InvitationRegistration invitation;
    private String message="初期化中",selfCheck="自己確認: 未実行";
    private boolean ready,busy,joining,selfCheckPassed;
    private boolean savedMember,savedAdmin,administrator;
    private String publicGroup="";
    private long tx,rx,reject,joinBegan,connectBegan;
    private boolean established;
    private final ReconnectSupervisor reconnect=new ReconnectSupervisor();
    private final ProofRequests proofRequests;
    private final java.util.Map<String,byte[]> deliverySessions=new java.util.HashMap<>();
    private long lastOwnRenewalCheck,lastRenewalAttempt;



    private boolean ownRenewalChecked,renewalAttempted;
    private boolean certificateExpired,keyMissed,revokedPeerForgotten;
    private boolean storageStopped;
    private String storageWarning="";
    private boolean invalidStopMarker;
    private long recoveryBegan;
    private boolean committedNotApplied;
    private boolean recoveryUnavailable;
    /**
     * グループを手放して読み直す開き直しをまたいで引き継ぐ握手の時刻（DTAK-35。04 §3.4）。手放す前に、グループが覚えている
     * 最後の時刻を足し込み、次に口を開くとき（openMember）に渡す。増えるだけ。メモリだけに持ち、保存しない。ログに出さない。
     * 消去・新しいグループの作成・加入と入り直しの確定（握手の鍵が変わるとき）で忘れる。作業の列だけで触る。
     * <p>
     * Handshake timestamp carried over across reopens that release and reload the group (DTAK-35; 04 §3.4). Before releasing, the last
     * timestamp the group remembers is folded in, and it is passed on the next endpoint open (openMember). It only increases. Held only
     * in memory and not saved. Not logged. Forgotten on erase, creating a new group, and confirming a join or rejoin (when the handshake
     * key changes). Touched only on the worker queue.
     */
    private java.time.Instant carriedTimestamp;
    /**
     * グループの最後の握手の時刻を、引き継ぐ時刻へ足し込む（増えるだけ）。
     * <p>
     * Folds the group's last handshake timestamp into the carried-over timestamp (it only increases).
     */
    private void carryTimestamp(){
        if(group==null)return;
        java.time.Instant last=group.sessionTimestamp();
        if(last!=null&&(carriedTimestamp==null||last.isAfter(carriedTimestamp)))carriedTimestamp=last;
    }
    private static final String RECOVERY_UNAVAILABLE="保存がいっぱい。取り直せないため通信を止めています。消去して新しい招待で入り直せます";
    private AdministrationPreparation preparation;
    private Ticket preparationTicket;
    private long preparationGeneration;
    private byte[] preparationBasis;
    private boolean preparingInvitation;
    private int invitationSide;
    private Object confirmation;
    private boolean managementBusy;
    // 個別削除の確認の基準は、準備へ移っても保存まで保つ。
    // Keep the individual-removal confirmation basis through preparation until persistence.
    private ManagementPending managementPending,removalBasis;
    private enum ManagementStep {ROTATE,NAMING_WAIT,NAMING_CONFIRM,LABEL_INPUT,LABEL_SAVE,CHOOSE,ACTION,REQUEST,OFFER_WAIT}
    enum ManagementAction {RENAME,APPROVE,OFFER,REMOVE,REVOKE}
    static final class NamedChoice {
        final Object token;final String label;
        NamedChoice(Object token,String label){this.token=token;this.label=label;}
        @Override public String toString(){return "Named choice";}
    }
    private static final class ManagementPending {
        Object token=new Object();final Ticket ticket;final long generation,keyVersion;
        final byte[] basis,revocations;byte[] localCertificate;final LanGroup owner;
        final Map<String,String> aliases;
        ManagementStep step=ManagementStep.ROTATE;
        final Map<String,byte[]> baseline=new HashMap<>();
        NamingCandidates namingCandidates;
        AdminRecords.Record target,targetReplacement;byte[] targetSession;String label;
        ManagementAction action;boolean naming;
        // OFFER を送る直前の単調時計の値。OFFER_WAIT の期限の起点（04 §4.5）。
        // Monotonic clock value just before sending OFFER; the start of the OFFER_WAIT deadline (04 §4.5).
        long offerBegan;
        final Map<Object,AdminRecords.Record> choices=new LinkedHashMap<>();
        ManagementPending(Ticket ticket,long generation,LanGroup group){
            this.ticket=ticket;this.generation=generation;owner=group;keyVersion=group.keyVersion;
            basis=group.state.administrators().encode();revocations=group.state.revocations().encode();localCertificate=group.certificate.encode();
            aliases=group.management==null?Map.of():group.management.aliases;
        }
        @Override public String toString(){return "Management confirmation";}
    }
    private GroupAdministration incomingAdministration;
    private final Map<String,AdministrationRequest> administrationRequests=new HashMap<>();
    private static final class AdministrationRequest {
        final AdminControl message;final byte[] session,certificate;
        AdministrationRequest(AdminControl message,byte[] session,AdminRecords.Record certificate){this.message=message;this.session=session.clone();this.certificate=certificate.encode();}
        @Override public String toString(){return "Administration request";}
    }
    private AdminControl outboundAdministration;
    private boolean refreshManagement;
    private boolean individualRemoval;
    private LanGroup unknownOwner;
    private AdminRecords.Record unknownList,unknownLocal;
    private byte[] unknownSecret;
    private int unknowns;

    private long publicExpiry;private int publicRenewals;
    private static final String JOIN_FAILED="加入できませんでした。管理者側の状態も確認してください。管理者が招待を出せる場合は、新しい招待でやり直してください";
    private static final String RENEW_FAILED="証明書の更新に失敗しました。接続するを押してください";
    private static final String EXPIRED="証明書の期限が切れました。管理者の新しい招待を読んでください";
    private static final String CLOCK="端末の時計がずれています。時計を合わせてからATAKを起動し直してください";
    private static final String INTERNAL="内部の異常で通信を止めました。記録は消していません";
    // OFFER_WAIT の期限が切れたときの固定文（04 §4.5）。
    // Fixed text shown when the OFFER_WAIT deadline passes (04 §4.5).
    static final String OFFER_EXPIRED="相手の確認が届かないため、操作を取り消しました。管理者にするを押してやり直してください";
    // 保存の前に付与を取り消したときの固定文（04 §4.5、DTAK-31）。付け直しの手順も案内する（DTAK-30）。
    // Fixed text shown when the grant is cancelled before storage (04 §4.5, DTAK-31); it also guides the re-grant procedure (DTAK-30).
    static final String GRANT_CANCELLED="管理者の権限を受け取れなかったため、操作を取り消しました。ほかの管理者に、管理者から外してから管理者にするを押し直してもらってください";
    private static final String RETRY_STOPPED="続けて3回失敗したため、自動のつなぎ直しを止めました。原因を直してから接続するを押してください";
    interface Action {void run()throws Exception;}
    LanController(Ui ui,LanRuntime runtime) {
        this.ui=ui;this.runtime=runtime;worker=runtime.worker;main=action->runtime.main.accept(()->runMain(action));clock=runtime.clock;random=runtime.random;proofRequests=new ProofRequests(random,runtime.nanos);
        submit(()->{
            if(clock.millis()<0){message=CLOCK;return;}
            runtime.selfCheck.run();CoreSelfCheck.run(clock,runtime.nanos);
            selfCheckPassed=true;selfCheck="自己確認: 成功";log("Self-check PASS: Noise_IKpsk2 handshake, transport, TOTP; clock=elapsedRealtimeNanos");
            store=runtime.stores.open();
            // 位置を送るかの選択を、同期を始める前に保存から読んでハブへ伝える（9 章の 43）。
            // The position choice is read from storage and passed to the hub before sync starts (chapter 9 item 43).
            applyPosition();
            try{group=store.load(clock);}
            catch(StateSettings.Rollback e){ready=false;message="保存が古い状態に戻っています";return;}
            catch(StoredCertificateFailure e){
                if(e.reason==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_INVALID){eraseInvalidCertificate();}
                else {ready=false;message=e.reason==UdpEndpoint.CloseReason.CLOCK_FAILURE?CLOCK:INTERNAL;}
                return;
            }catch(SecurityException e){ready=false;message=INTERNAL;return;}
            if(group!=null&&!group.storageBlocked)loadSync();
            wifi=runtime.network.open(()->enqueue(this::networkChanged));var initial=wifi.snapshot();observed=initial.link;observedRevision=initial.revision;ready=true;savedMember=group!=null;
            message=group==null?(store.erased()?"消去済み。グループを作るか、新しい招待を読んでください":"未所属"):"保存した所属を復元しました";
            log(group==null?"LAN_READY":"LAN_RESTORED");
            if(group!=null){
                certificateExpired=group.localCertificateReason()==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED&&!group.isAdministrator();
                if(certificateExpired)message=EXPIRED;
                else if(selection()!=null){
                    reconnect.enable(runtime.nanos.getAsLong());
                    try{openMember();startPeer();}
                    catch(RenewalSaveFailure e){reconnect.stop();message=RENEW_FAILED;}
                }
            }
            if(endpoint==null)releaseGroup();
        });
        worker.repeat(()->{if(!stopped)try{poll();stopForInvalidStopMarker();}catch(Exception e){fail("状態を確かめられません。通信を停止しました");}});
        worker.repeatSync(()->{if(!stopped)try{pollSync();}catch(CotSync.ExternalCapacityException e){externalLimitReached=true;fail("外来の印の上限に達したため同期を止めました。消去して作成か加入をやり直してください");}catch(RuntimeException e){fail("同期を保存できません。消去して作成か加入をやり直してください");}});
    }
    private void log(String fixed){runtime.log.accept(fixed);}
    Ticket ticket(){return new Ticket(ui.screenEpoch(),networkGeneration.get(),networkSnapshot());}
    private LanRuntime.NetworkSnapshot networkSnapshot(){return wifi==null?new LanRuntime.NetworkSnapshot(null,0):wifi.snapshot();}
    boolean accepts(Ticket ticket){return ticket!=null&&!stopped&&!mainFailed.get()&&ticket.screen==ui.screenEpoch()
            &&ticket.network==networkGeneration.get()&&ticket.revision==networkSnapshot().revision&&ui.foreground();}
    private boolean acceptsEpoch(Ticket ticket){return ticket.screen==ui.screenEpoch()&&ticket.network==networkGeneration.get()
            &&ticket.revision==networkSnapshot().revision;}
    private void requireTicket(Ticket ticket)throws Unavailable {
        if(ticket==null||ticket.screen!=ui.screenEpoch()||ticket.network!=networkGeneration.get()
                ||ticket.revision!=networkSnapshot().revision||!same(ticket.link,selection()))throw new Unavailable("画面かWi-Fiが変わりました。もう一度押してください");
    }
    private static boolean same(LanRuntime.Link a,LanRuntime.Link b){return a==null?b==null:a.same(b);}
    /** mainのコールバックも同じ口で実行し、失敗通知自身の例外では再通知しない。 */
    void runMain(Runnable action){
        try{action.run();}
        catch(RuntimeException e){
            SensitiveImage.attempt(ui::hideSensitive);
            if(mainFailed.compareAndSet(false,true))enqueue(()->fail("処理できません。通信を停止しました"));
        }
    }
    private void enqueue(Runnable action){enqueue(action,()->{});}
    private void enqueue(Runnable action,Runnable discarded){
        if(stopped){discarded.run();return;}
        try{worker.execute(()->{
            if(stopped){discarded.run();return;}
            try{action.run();}catch(Exception|LinkageError e){fail("処理できません。通信を停止しました");}
        });}catch(RejectedExecutionException ignored){discarded.run();}
    }
    private void submit(Action action){submit(action,()->{});}
    private void submit(Action action,Runnable discarded){enqueue(()->{
        busy=true;publish();
        try{action.run();}catch(Unavailable e){message=e.getMessage();if(endpoint==null)releaseGroup();}
        catch(Exception|LinkageError e){fail("処理できません。通信を停止しました");}
        finally{stopForInvalidStopMarker();busy=false;publish();}
    },discarded);}
    private void fail(String fixed) {
        if(storageStopped||group!=null&&group.storageBlocked)fixed="保存がいっぱい";
        reconnect.stop();
        generation.incrementAndGet();try{stopNetwork();}catch(Exception ignored){}releaseGroup();
        ready=false;joining=false;message=fixed;main.accept(()->{if(!stopped)ui.hideSensitive();});log("LAN_STOPPED");publish(true);
    }
    private LanRuntime.Link selection(){return wifi==null?null:wifi.current();}
    private LanRuntime.Link requireWifi()throws Unavailable {
        LanRuntime.Link selected=selection();if(selected==null)throw new Unavailable("Wi-FiのIPv4がありません。接続してから押してください");return selected;
    }
    private void requireReady()throws Unavailable {
        if(storageStopped||group!=null&&group.storageBlocked||persistence!=null&&!persistence.statusText().isEmpty())throw new Unavailable("保存がいっぱい");
        if(!ready||joining||releasePending||mainFailed.get()||persistence!=null&&persistence.state()!=CorePersistenceCoordinator.State.RUNNING)throw new Unavailable("今は操作できません");
    }
    private void requireGroup()throws Exception {
        if(group==null&&savedMember)group=store.load(clock);
        if(group!=null&&group.storageBlocked)throw new Unavailable("保存がいっぱい");
    }
    private void rememberPublicGroup() {
        if(group==null||releasePending)return;administrator=group.isAdministrator();savedMember=true;savedAdmin=group.isAdministrator()&&group.peerCertificate==null;
        storageStopped|=group.storageBlocked;invalidStopMarker|=group.invalidStopMarker;
        publicGroup="\nグループ: 参加済み\n相手: "+(group.peerCertificate==null?"未登録":"登録済み");
        publicExpiry=group.certificate.expiresAt();publicRenewals=group.renewalCount;
        revokedPeerForgotten|=group.revokedPeerForgotten;
        if(group.pendingRenewalReason()==UdpEndpoint.CloseReason.INTERNAL_FAILURE)storageWarning="保存した証明書の更新を1件捨てました。次の更新で作り直します";
    }
    private boolean releasePending;
    private void releaseGroup(){
        rememberPublicGroup();
        unknownOwner=null;unknownList=unknownLocal=null;unknownSecret=null;
        // 閉じると時刻も消えるので、閉じる前に引き継ぐ時刻へ足し込む（DTAK-35）。
        // Closing also erases the timestamp, so fold it into the carried-over timestamp before closing (DTAK-35).
        carryTimestamp();
        if(group!=null){releasePending=!group.tryClose();if(!releasePending)group=null;}
    }
    private void retryRelease(){if(releasePending)releaseGroup();}
    void create(){submit(()->{
        requireReady();requireWifi();if(!StoreRecovery.canCreate(savedMember||group!=null,store.erasing()))throw new Unavailable("作成できません");
        LanGroup created=LanGroup.create(store.port(),clock,random);
        try{store.create(created);group=created;created=null;}finally{if(created!=null)created.close();}
        // 新しいグループは新しい握手の鍵なので、前の時刻を引き継がない（DTAK-35）。
        // A new group has a new handshake key, so the previous timestamp is not carried over (DTAK-35).
        carriedTimestamp=null;
        reconnect.enable(Long.MAX_VALUE);openMember();message="グループを作成しました";log("LAN_GROUP_CREATED");
    });}
    private UdpEndpoint.Receiver receiver(long epoch) {return new UdpEndpoint.Receiver(){
        public void receive(byte[] peer,byte[] plain){}
        public void receive(byte[] peer,byte[] session,byte[] plain){
            if(stopped||epoch!=generation.get()||plain.length==0)return;
            var coordinator=persistence;var receivedClock=managementClock;
            if(coordinator!=null){
                var state=coordinator.state();
                if(state==CorePersistenceCoordinator.State.STORAGE_FAILED)return;
                if(state==CorePersistenceCoordinator.State.PERSISTING){
                    try{ManagementPage.decodeEnvelope(plain);}
                    catch(IllegalArgumentException invalid){return;}
                }
            }
            if(inbox.offer(epoch,peer,session,plain,receivedClock==null?0:receivedClock.millis()))scheduleDrain();
        }
    };}
    private void scheduleDrain(){
        if(!draining.compareAndSet(false,true))return;
        enqueue(this::drainInbox,()->{draining.set(false);inbox.clear();});
    }
    private void drainInbox(){
        try {
            for(int i=0;i<32;i++) {
                if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.PERSISTING)break;
                SyncInbox.Packet packet=inbox.take();if(packet==null)break;
                try(packet) {
                    if(packet.epoch!=generation.get()||endpoint==null)continue;
                    byte[] current=endpoint.sessionId(packet.peer);
                    try{if(current==null||!Crypto.equal(current,packet.session))continue;}
                    finally{Crypto.wipe(current);}
                    if(roster!=null&&roster.receive(packet.peer,packet.session,packet.wire,packet.receivedAt)){
                        if(persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED){
                            storageStopped=true;reconnect.stop();message="保存がいっぱい";stopNetwork();
                        }
                        continue;
                    }
                    if(dht!=null&&dht.receiveAnnouncement(packet.peer,packet.session,packet.wire,packet.receivedAt,recovery))continue;
                    if(recovery!=null&&recovery.receive(packet.peer,packet.session,packet.wire,packet.receivedAt)){
                        if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED){
                            storageStopped=true;reconnect.stop();message="保存がいっぱい";stopNetwork();
                        }else finishRecovery();
                        continue;
                    }
                    if(persistence!=null&&!persistence.permits(CorePersistenceCoordinator.Operation.COT_RECEIVE))continue;
                    if(LanSupport.isTestData(packet.wire)){rx++;log(LanSupport.receipt(rx));}
                    else if(DhtWire.isDht(packet.wire)){
                        if(dht==null||!dht.receive(packet.peer,packet.session,packet.wire))reject++;
                        if(committedNotApplied){stopNetwork();continue;}
                        if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED){
                            storageStopped=true;reconnect.stop();message="保存がいっぱい";stopNetwork();
                        }
                    }
                    else if(AdminControl.isEnvelope(packet.wire)){receiveAdministration(packet.peer,packet.session,packet.wire);}
                    else if(RenewalMessage.isManagement(packet.wire)){receiveProofRenewal(packet.peer,packet.session,packet.wire);}
                    else if(receiveRenewal(packet.wire)){}
                    else if(sync!=null){
                        // mainですでに見た外来を保存し、受信処理の期限判定より先に計時を止める。
                        pollSync();
                        if(sync!=null&&permits(CorePersistenceCoordinator.Operation.CATCH_UP)){
                            sync.connected(packet.peer,packet.session);
                            if(permits(CorePersistenceCoordinator.Operation.COT_RECEIVE))sync.receive(packet.peer,packet.session,packet.wire);
                            if(permits(CorePersistenceCoordinator.Operation.CATCH_UP))sync.poll();
                        }
                    }
                    else reject++;
                }
            }
        } finally {
            draining.set(false);if(inbox.size()!=0&&(persistence==null||persistence.state()!=CorePersistenceCoordinator.State.PERSISTING))scheduleDrain();
        }
        stopForInvalidStopMarker();
        publish();
    }
    /**
     * 動いている間の保存や口を開く準備で停止印の破損に気づいたら、起動前の検査と同じ固定文にし、開いている口を閉じる（DTAK-20。04 §4.5）。
     * <p>
     * When a save or network preparation while running finds a broken stop marker, use the same fixed text as the startup check and close the open endpoint (DTAK-20, 04 §4.5).
     */
    private void stopForInvalidStopMarker(){
        if(group==null||!group.invalidStopMarker)return;
        invalidStopMarker=true;storageStopped=true;
        if(endpoint==null)return;
        reconnect.stop();
        try{stopNetwork();}catch(RuntimeException e){log("LAN_STOPPED");}
        publish();
    }
    private void opened(UdpEndpoint next,LanRuntime.Link selected){endpoint=next;bound=selected;established=false;}
    private void closed(long epoch,UdpEndpoint.CloseReason reason){enqueue(()->{
        if(epoch!=generation.get())return;
        if(joiningOperation!=null){failedJoin();log("LAN_ENDPOINT_CLOSED reason="+reason.name());publish();return;}
        if(reason==UdpEndpoint.CloseReason.CLOSED_BY_CALLER)return;
        if(recoveringNetwork||group!=null&&group.storageBlocked){
            storageStopped=true;reconnect.stop();stopNetwork();message="保存がいっぱい";publish();return;
        }
        boolean expiredAdministrator=reason==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED&&group!=null&&group.isAdministrator();
        stopNetwork();if(!expiredAdministrator)releaseGroup();joining=false;
        if(expiredAdministrator){openExpiredAdministrator();}
        else if(reason==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_INVALID){
            reconnect.stop();try{eraseInvalidCertificate();}catch(Exception e){fail("消去を完了できません。通信を停止しました");return;}
        }else if(reason==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED){reconnect.stop();certificateExpired=true;message=EXPIRED;}
        else if(reason==UdpEndpoint.CloseReason.CLOCK_FAILURE||reason==UdpEndpoint.CloseReason.RANDOM_FAILURE||reason==UdpEndpoint.CloseReason.RECEIVE_FAILURE){
            reconnect.failed(runtime.nanos.getAsLong());
            message=reconnect.active()?(reason==UdpEndpoint.CloseReason.CLOCK_FAILURE?"時計の確認に失敗しました。つなぎ直します":reason==UdpEndpoint.CloseReason.RANDOM_FAILURE?"乱数の取得に失敗しました。つなぎ直します":"受信に失敗しました。つなぎ直します"):RETRY_STOPPED;
        }else{reconnect.stop();message=INTERNAL;}
        log("LAN_ENDPOINT_CLOSED reason="+reason.name());
        main.accept(()->{if(!stopped)ui.hideSensitive();});publish();
    });}

    private void openExpiredAdministrator(){
        reconnect.stop();certificateExpired=false;
        try{openMember();reconnect.enable(runtime.nanos.getAsLong());startPeer();message="握手中";}
        catch(Unavailable e){reconnect.stop();releaseGroup();if(ready)message=e.getMessage();}
        catch(Exception e){reconnect.stop();releaseGroup();if(ready)message=RENEW_FAILED;}
    }
    private volatile CorePersistenceCoordinator persistence;
    private RevocationUnion managementUnion;
    private volatile Clock managementClock;
    private RevocationRecovery recovery;
    private RosterExchange roster;
    private SessionManager managedSessions;
    private boolean recoveringNetwork;
    private interface SavedAction<T>{T run()throws Exception;}
    private <T> T saving(SavedAction<T> action)throws Exception{
        if(persistence==null)return action.run();
        Object[] result={null};Exception[] failure={null};
        try{persistence.saveUnchanged(()->{try{result[0]=action.run();}catch(Exception e){failure[0]=e;}});}
        finally{retryRelease();}
        if(failure[0]!=null)throw failure[0];
        @SuppressWarnings("unchecked") T value=(T)result[0];return value;
    }
    private void openMember()throws Exception {
        boolean limited=group.recoveryRequirement!=null;
        if(group.storageBlocked&&!limited)throw new Unavailable("保存がいっぱい");
        if(!limited)store.prepareNetwork(group);
        stopNetwork();
        recoveringNetwork=limited;recoveryUnavailable=false;if(limited)recoveryBegan=runtime.nanos.getAsLong();
        if(group.isAdministrator()&&!limited){
            var renewed=group.state.renewOwnCertificate(group.certificate,group.handshakeSecret,group.identitySecret,group.administratorSecret);
            if(renewed!=null)try{saving(()->store.saveLocalRenewal(group,renewed));}
            catch(RuntimeException e){throw e;}catch(Exception e){throw new RenewalSaveFailure();}
        }
        LanRuntime.Link selected=requireWifi();long epoch=generation.incrementAndGet();
        if(!limited)startSync();
        UdpEndpoint.DatagramIo socket;
        try{socket=selected.open(store.port());}catch(Exception e){stopNetwork();throw new Unavailable("待ち受けを開けません。ポートを確かめてください");}
        SessionManager sessions=null;
        try {
            // 相手の枠が期限切れでなければ、核の表に入る（LanGroup.sessions と同じ式。04 §4.4。あとで切れても表に残る）。
            // 核には問い合わせない（問い合わせは核の期限の検査を走らせ、管理を閉じることがあるため）。
            // 表に入れる判定より前に決めるので、間で枠が切れても、作り直しが 1 回余分に起きるだけで済む。
            // When the peer's slot is not expired, it enters the core table (the same expression as LanGroup.sessions;
            // 04 §4.4; it stays there even after it expires). The core is not asked (asking runs the core's expiry check,
            // which may close management). This is decided before the table decision, so if the slot expires in between,
            // the only cost is one extra recreation.
            boolean slotInCore=group.peerCertificate!=null
                    &&group.state.localCertificateReason(group.peerCertificate,group.peerCertificate.field(1))!=UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED;
            // 開き直しをまたいで引き継ぐ握手の時刻を渡す（DTAK-35。04 §3.4）。
            // Pass the handshake timestamp carried over across reopens (DTAK-35; 04 §3.4).
            group.carryTimestamp(carriedTimestamp);
            sessions=group.sessions(clock,runtime.nanos);
            peerInCore=slotInCore;
            managementClock=new MonotonicClock(runtime.nanos);
            managementUnion=new RevocationUnion(group.groupId,new AdminStateTrust(group.state));
            persistence=new CorePersistenceCoordinator(group.state,sessions,managementUnion,
                    clock,managementClock,group.recoveryRequirement);
            UdpEndpoint next=new UdpEndpoint(sessions,group.state,socket,receiver(epoch),
                    UdpEndpoint.DEFAULT_INTERVAL,runtime.nanos,reason->closed(epoch,reason));
            SessionManager managed=sessions;sessions=null;
            opened(next,selected);
            managedSessions=managed;
            recovery=new RevocationRecovery(group,managed,persistence,managementClock,random,()->store.persistenceHooks(group),new RevocationRecovery.Transport(){
                public boolean send(byte[] peer,byte[] session,byte[] wire){return next.sendIfSession(peer,session,wire);}
                public void start(byte[] peer){next.start(peer);}
                public void rejected(ManagementPageSender.Offer result){reject++;}
            });
            roster=new RosterExchange(group,managed,persistence,managementClock,store,recovery);
            if(!limited)startDht(next,managed,selected,epoch);
            else message="保存がいっぱい";
            if(group.peerCertificate!=null){next.expectPeerCertificate(group.peerCertificate);next.setPeerAddress(Crypto.blake2s(group.peerCertificate.field(0)),group.peerAddress);}
            else if(group.pendingHandshake!=null)next.pinPeerAddress(group.pendingHandshake,group.pendingAddress);
        }catch(Exception e){socket.close();if(sessions!=null)sessions.close();stopNetwork();throw e;}
    }
    private void finishRecovery()throws RuntimeException {
        if(!recoveringNetwork||persistence==null||persistence.state()!=CorePersistenceCoordinator.State.RUNNING)return;
        if(group.storageBlocked||group.recoveryRequirement!=null||group.localCertificateReason()!=UdpEndpoint.CloseReason.RUNNING){
            storageStopped=true;message="保存がいっぱい";stopNetwork();return;
        }
        try{
            recoveringNetwork=false;recoveryUnavailable=false;storageStopped=false;inbox.clear();startSync();
            startDht(endpoint,managedSessions,bound,generation.get());message="保存した所属を復元しました";
        }catch(Exception failure){message="保存がいっぱい";stopNetwork();}
    }
    private SyncState loadSync()throws Exception {
        try{SyncState state=store.loadSync(group);loadedExternal=store.loadExternal(group);
            boolean migrated=loadedExternal.migrateLegacy();
            if(migrated)store.saveExternal(group,loadedExternal);
            externalLimitReached=loadedExternal.full();syncUidLimitReached=state.uidCount()>=SyncState.MAX_UIDS;return state;}
        catch(Exception e){fail("同期の記録を開けません。消去して作成か加入をやり直してください");throw new Unavailable("同期の記録を開けません。消去して作成か加入をやり直してください");}
    }
    private void startSync()throws Exception {
        SyncState initial=loadSync();
        importStatus.start(loadedExternal.size());
        captureBaseline.restore(initial);
        long epoch=generation.get();syncReceived=initial.receivedUids();importExternal=loadedExternal;
        var imports=new CotImportGate(main,()->!stopped&&epoch==generation.get(),()->importExternal,source,CotPort.REAL_IMPORT_ENABLED,runtime.cot::accept,importStatus::gateSkipped,importStatus::invalidInput);
        // メモリと退避の上限は、同期を始めるときに動いているグループの数で分ける（04 §8.4・9 章の 39 b）。1 つのときは今と同じ値。
        // Memory and spill limits are split by the number of running groups when sync starts (04 §8.4, chapter 9 item 39 b). With one group they are today's values.
        int share=GroupBudget.share(runtime.groupShare.getAsInt());
        var limits=GroupBudget.limits(runtime.syncLimits,share);
        var cache=new SyncCache(store.openSpill(group,share),GroupBudget.cacheBytes(limits,share),GroupBudget.cacheEntries(share),runtime.nanos,random);
        try{sync=new CotSync(group.id(),initial,clock,runtime.nanos,new CotSync.Store(){
            private void saved(SyncState snapshot){syncUidLimitReached=snapshot.uidCount()>=SyncState.MAX_UIDS;syncReceived=snapshot.receivedUids();runtime.cot.saved(syncReceived);runtime.cot.captureSaved(snapshot);}
            public void save(SyncState snapshot)throws Exception{store.saveSync(group,snapshot);saved(snapshot);}
            public SyncState load()throws Exception{return store.loadSync(group);}
            public boolean encoded(){return true;}
            public byte[] loadEncoded()throws Exception{return store.loadSyncEncoded(group);}
            public void saveEncoded(SyncState snapshot,byte[] encoded)throws Exception{store.saveSyncEncoded(group,snapshot,encoded);saved(snapshot);}
        },
                (peer,session,plain)->endpoint!=null&&endpoint.sendIfSession(peer,session,plain,CorePersistenceCoordinator.Operation.COT_SEND),
                imports::notice,random,MINIMUM_COT_INTERVAL_NANOS,loadedExternal,
                marks->{store.saveExternal(group,marks);importExternal=marks;externalLimitReached=marks.full();importStatus.savedMarks(marks.size());},limits,cache);}
        catch(RuntimeException e){cache.close();throw e;}
        loadedExternal=null;
        String selfUid=runtime.cot.selfUid();
        if(runtime.cot!=CotPort.NONE&&(selfUid==null||!sync.protectPosition(selfUid)))throw new IllegalStateException("自分の位置を識別できません");
        main.accept(()->{
            if(stopped||epoch!=generation.get())return;
            runtime.cot.captureSaved(initial);
            runtime.cot.saved(syncReceived);
            runtime.cot.start(new CotPort.Listener(){
                public void captureStarted(){enqueue(()->{if(!stopped&&epoch==generation.get()&&sync!=null&&permits(CorePersistenceCoordinator.Operation.CATCH_UP))sync.beginCreatedCapture();});}
                public void position(String uid,byte[] xml){if(!stopped&&epoch==generation.get()&&Objects.equals(uid,selfUid))source.position(uid,xml);}
                public void external(String uid){if(!stopped&&epoch==generation.get()&&!Objects.equals(uid,selfUid))source.external(uid);}
                public boolean externalMarked(String uid){return !stopped&&epoch==generation.get()&&source.externalMarked(uid,()->importExternal);}
            },this::runMain);
        });
    }
    private void pollSync(){
        if(sync==null||!permits(CorePersistenceCoordinator.Operation.CATCH_UP))return;
        boolean previousLimit=syncUidLimitReached,previousExternalLimit=externalLimitReached;
        runtime.cot.poll(runtime.nanos.getAsLong());
        if(runtime.cot.failed()){fail("柵を登録できなかったため同期を止めました。ATAK を起動し直してください");return;}
        try(var batch=source.take()){
            for(var fingerprint:batch.external)if(permits(CorePersistenceCoordinator.Operation.COT_SEND))sync.externalFingerprint(fingerprint);
            if(batch.xml!=null)try(var candidate=captureBaseline.candidate(batch.uid,batch.xml,true)){
                if(candidate!=null&&permits(CorePersistenceCoordinator.Operation.COT_SEND)&&sync.publish(candidate.uid,candidate.xml,SyncState.Origin.LOCAL_POSITION)){
                    sync.flush();captureBaseline.saved(sync.snapshot().get(candidate.uid));
                }
            }
            if(batch.overflow){sync.flush();throw new CotSync.ExternalCapacityException();}
            sync.flush();batch.committed();
        }
        if(permits(CorePersistenceCoordinator.Operation.CATCH_UP))sync.expireExternal();
        if(permits(CorePersistenceCoordinator.Operation.CATCH_UP))sync.poll();
        String nextStatus=runtime.cot.captureStatus();boolean captureChanged=!captureStatus.equals(nextStatus);captureStatus=nextStatus;
        if(previousLimit!=syncUidLimitReached||previousExternalLimit!=externalLimitReached||captureChanged)publish();
    }
    private boolean permits(CorePersistenceCoordinator.Operation operation){
        return !stopped&&(persistence==null||persistence.permits(operation));
    }
    private void coordinated(CorePersistenceCoordinator.Operation operation,Runnable action){
        if(stopped)return;
        var coordinator=persistence;if(coordinator==null)action.run();else coordinator.execute(operation,action);
    }
    void debugFence(){debugFence(false);}
    void debugFenceOnly(){debugFence(true);}
    private void debugFence(boolean only){submit(()->{
        requireReady();
        if(!BuildConfig.DEBUG||sync==null||!runtime.cot.ready())throw new Unavailable("柵を登録できません。登録の状態を確かめてください");
        if(!sync.registerReceivedUid(CotPort.FIXTURE_UID))throw new Unavailable("試験の記録を保存できません");
        sync.flush();long epoch=generation.get();
        main.accept(()->{if(!stopped&&epoch==generation.get()){if(only)runtime.cot.debugFenceOnly();else runtime.cot.debug();}});
    });}
    void debugFenceSend(CotPort.Send method){submit(()->{
        long epoch=generation.get();main.accept(()->{if(!stopped&&epoch==generation.get())runtime.cot.debugSend(method);});
    });}
    void connect(){submit(()->{
        requireReady();requireWifi();requireGroup();
        if(certificateExpired){message=EXPIRED;releaseGroup();return;}
        if(group==null){message="先にグループに入ってください";return;}
        if(endpoint==null&&group.isAdministrator()&&group.localCertificateReason()==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED){openExpiredAdministrator();return;}
        // 口が閉じている間に自分の証明書が切れたメンバーは、核が自分の証明書を断るので口を開けない。
        // 口が期限切れで閉じたとき（closed）と同じに、期限切れの文を出して入り直しを待つ（04 §4.4。DTAK-26 より前からの不具合）。
        // A member whose own certificate expired while the endpoint was closed cannot open it, because the core refuses
        // its own certificate. As when the endpoint closes on expiry (closed), show the expiry text and wait for a rejoin
        // (04 §4.4; a defect that predates DTAK-26).
        if(endpoint==null&&!group.isAdministrator()&&group.localCertificateReason()==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED){
            reconnect.stop();certificateExpired=true;message=EXPIRED;releaseGroup();return;
        }
        reconnect.enable(runtime.nanos.getAsLong());
        if(endpoint==null)try{openMember();}catch(RenewalSaveFailure e){reconnect.stop();releaseGroup();message=RENEW_FAILED;return;}
        if(group.peerCertificate==null){message=group.pendingHandshake==null?"相手の加入を待っています":"管理者からの接続を待っています";return;}
        byte[] peer=Crypto.blake2s(group.peerCertificate.field(0));
        if(!endpoint.isEstablished(peer)){startPeer();message="握手中";log("LAN_HANDSHAKE_STARTED");}
    });}
    void showInvitation(Ticket ticket){showInvitation(ticket,512);}
    void showInvitation(Ticket ticket,int imageSide){showInvitation(ticket,imageSide,false);}
    void showRejoinInvitation(Ticket ticket,int imageSide){showInvitation(ticket,imageSide,true);}
    private void showInvitation(Ticket ticket,int imageSide,boolean explicitRejoin){submit(()->{
        requireTicket(ticket);
        requireReady();requireWifi();requireGroup();if(group==null||!group.isAdministrator()||group.peerCertificate!=null&&!explicitRejoin
                &&group.state.localCertificateReason(group.peerCertificate,group.peerCertificate.field(1))!=UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED)throw new Unavailable("招待を作れません");
        if(endpoint==null)openMember();
        if(invitation!=null){
            // 登録を取り替える前にjoinの作業も止め、古いproviderの秘密を消す。
            openMember();
        }else if(peerInCore&&group.peerCertificate!=null
                &&group.state.localCertificateReason(group.peerCertificate,group.peerCertificate.field(1))==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED){
            // 作り直すと進行中の管理の操作（OFFER_WAIT など）が文なしで消えるので、先に今までどおりの文で断る。
            // Recreating would silently drop a management operation in progress (such as OFFER_WAIT), so refuse first with the usual texts.
            if(preparation!=null)throw new Unavailable("確認中の操作を終えてください");
            if(managementPending!=null)throw new Unavailable("今は操作できません");
            // 相手の枠が切れても、核の表には無効の印で残り、入り直しのあとに管理者から始める 1 通目を核が断る。
            // 口を作り直して、期限切れの相手を表から外す（04 §4.4。ほかのセッションも一度切れる）。
            // Even after the peer's slot expires, the core table keeps it marked invalid, and the core refuses the
            // administrator-started first message after the rejoin. Recreate the endpoint to drop the expired peer from
            // the table (04 §4.4; other sessions also drop once).
            openMember();
        }
        if(preparation!=null)throw new Unavailable("確認中の操作を終えてください");
        beginPreparation(ticket,imageSide,true);
    });}
    private void displayPreparedInvitation(Ticket ticket,int imageSide)throws Exception {
        requireTicket(ticket);requireReady();
        byte[] totp=LanGroup.random(random);byte[] pixels=null;
        try(var value=new Invitation(bound.address().getAddress(),store.port(),Crypto.x25519Public(group.handshakeSecret),Crypto.ed25519Public(group.administratorSecret),totp,group.groupId)) {
            long epoch=generation.get();
            register(value,epoch);
            pixels=runtime.qr.encode(value,imageSide);byte[] transferred=pixels;pixels=null;
            main.accept(()->{
                try {
                    if(stopped||epoch!=generation.get()||!accepts(ticket))return;
                    ui.qr(transferred);log("LAN_INVITATION_SHOWN");
                    enqueue(()->{if(epoch==generation.get()&&acceptsEpoch(ticket)){message="招待QRを表示しました";publish();}});
                }finally{Crypto.wipe(transferred);}
            });
            message="招待QRを準備しました";
        }finally{Crypto.wipe(totp);Crypto.wipe(pixels);}
    }
    // 控えから戻せないときの固定文（04 §8.1）。断った理由は出さない。
    // Fixed text when restoring from the backup is refused (04 §8.1). The reason is not shown.
    static final String RESTORE_UNAVAILABLE="管理者の鍵の控えから戻せません";
    // 戻した鍵の覚え（公開鍵・段階 1 の記録 2 件・外した戻した鍵）は、グループの保存（LanGroup.restored）に持つ。起動し直しても残る（04 §8.1。2026-12-05 の利用者の決定）。
    // The restored-key memory (public key, the two stage-1 records, removed restored keys) lives in the group's save (LanGroup.restored). It survives restarts (04 §8.1, the user's decision of 2026-12-05).
    // 外した戻した鍵が最新の一覧に戻ったときの固定文（04 §8.1。2026-12-05 の利用者の決定 A）。
    // Fixed text when a removed restored key is back in the latest list (04 §8.1, the user's decision A of 2026-12-05).
    static final String RESTORED_KEY_RETURNED="外した戻した鍵が、管理者の一覧に戻っています。その鍵が署名した証明書も有効に戻ります。管理者は段階 2 をやり直してください";
    /**
     * 管理者の鍵の控えから管理者の席を戻す（第14段の段階 1。04 §8.1）。核の {@link AdminRestore#prepare} が版 N+1 と記録を作り、
     * 新しい鍵の秘密と N+1 を 1 回の保存に入れてから状態に入れ、そのあとで記録を出す（先に出して落ちると席を失うため）。
     * 成功しても失敗しても、捨てられても控えは閉じる。断る文に理由と中身を入れない。
     * <p>
     * Restores the administrator seat from the administrator key backup (stage 1 of stage 14, 04 §8.1). The core {@link AdminRestore#prepare} makes version N+1 and the records;
     * the new key's secret and N+1 go into one save before the state takes them, and only then are the records published (publishing first and then failing would lose the seat).
     * The backup is closed on success, on failure and when the task is discarded. Rejection texts contain neither the reason nor the content.
     *
     * @param backup カメラで読んだ控え。ここで閉じる。The backup read by the camera. It is closed here.
     * @param ticket 読んだ画面の札。The ticket of the screen that read it.
     */
    void restoreAdministrator(AdminKeyBackup backup,Ticket ticket){submit(()->{
        try{
            requireTicket(ticket);requireReady();requireGroup();
            if(group==null||group.isAdministrator()||endpoint==null||managedSessions==null||!managementActive()||preparation!=null
                    ||managementPending!=null||outboundAdministration!=null||group.certificate.format()!=2
                    ||!permits(CorePersistenceCoordinator.Operation.ADMINISTRATION))throw new Unavailable(RESTORE_UNAVAILABLE);
            byte[] key=backup.administratorKey();
            AdminRestore.Result result;
            try{result=AdminRestore.prepare(backup,group.state,group.certificate,group.identitySecret,random);}
            catch(RuntimeException refused){throw new Unavailable(RESTORE_UNAVAILABLE);}
            try(result){saveRestored(result,key);}
        }finally{backup.close();}
    },backup::close);}
    // 段階 2 の前に名簿を埋める待ちの上限（仮に 600 秒。04 §8.1 の利用者の決定）。過ぎたら押すよう促す。自動では進めない。
    // Upper bound of the wait to fill the directory before stage 2 (provisionally 600 s, the user's decision in 04 §8.1). After it, the screen prompts a press; it does not proceed automatically.
    static final long STAGE_TWO_WAIT_NANOS=600_000_000_000L;
    // 次の版（N+3）を保存の前に出せなかったとき、自動で出し直すまでの間（04 §8.1）。
    // Interval before automatically retrying the next version (N+3) after it failed before its save (04 §8.1).
    static final long WINDOW_RETRY_NANOS=60_000_000_000L;
    // 段階 2 の待ちと確認で、件数の前に置く文。どちらも同じ数え方（戻した鍵が署名した証明書を持ち、認証済みで接続中の相手）にする。
    // Text placed before the count in the stage-2 wait and confirmation. Both count the same way (authenticated connected peers whose certificate the restored key signed).
    static final String STAGE_TWO_PEERS="切り替えを待つ接続中の相手: ";
    // 保存した相手の証明書の署名者が一覧から外れ、その相手を保存から捨てたときの文（04 §4.5・§8.1）。
    // Text shown when the signer of the saved peer's certificate left the list and that peer was dropped from the saved state (04 §4.5 and §8.1).
    // 同じ身元の入り直しは「所属済みです」で断られる。消去してから新しい招待で加入し直す道は通る（OnlineSignerRemovalTest）。
    // A rejoin with the same identity is refused with "所属済みです". Joining again through a new invitation after erase works (OnlineSignerRemovalTest).
    static final String SIGNER_REMOVED_PEER="保存した相手の証明書は外した管理者の署名のため、相手の登録を消しました。同じ相手が新しい証明書でつながっていれば、自動で登録し直します。そうでなければ、その相手は同じ身元では戻れません。相手の端末で消去してから、新しい招待で加入し直してください";
    private long restoredAt;
    // restoredAt を今の段階 2 の対象に合わせて測り始めたか。
    // Whether restoredAt has been started for the current stage-2 target.
    private boolean restoredClock;
    private boolean stageTwo;
    // 段階 2 の N+2 を出し終え、次の版（N+3）を待つ間 true。成功の文に使う。
    // True after stage 2 published N+2 while waiting for the next version (N+3). Used for the success text.
    private boolean stageTwoFinished;
    // 次の版を保存の前に出せなかったときの、次に試す時刻の起点。
    // Base time for the next attempt after the next version failed before its save.
    private boolean windowRetry;private long windowRetryAt;
    /**
     * 段階 2 を始める（04 §8.1）。既存の「管理者を外す」手順で、戻した鍵を外す N+2 の確認へ進む。N+2 を出したあとは、決まり（{@link #closeRemovalWindow}）で N+3 を出す。
     * <p>
     * Starts stage 2 (04 §8.1). With the existing "remove an administrator" procedure, it moves to the confirmation of N+2, which removes the restored key. After N+2, the rule ({@link #closeRemovalWindow}) publishes N+3.
     *
     * @param ticket 押した画面の札。The ticket of the screen that was pressed.
     */
    void beginStageTwo(Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        byte[] target=stageTwoKey();
        if(target==null||endpoint==null||managedSessions==null||!managementActive()
                ||preparation!=null||managementPending!=null)throw new Unavailable("今は段階 2 へ進めません");
        beginPreparation(ticket,0,false,List.of(target),false);
        stageTwo=true;Object token=confirmation;int online=preparation.preparation.incomplete();
        String text="戻した鍵を管理者から外します。外したあと、自動で次の版も出します。\n"+STAGE_TWO_PEERS+online+" 件。ほかの相手は、あとで戻す手順が要ります（同じ身元で戻れないときは、消去してから新しい招待で加入し直します）。";
        main.accept(()->{if(confirmation==token&&accepts(ticket))ui.confirmManagement(token,"段階 2 へ進みますか",text);});
    });}
    // 段階 2 の N+2 を出し終えた。待ちの時間の印を戻し、N+3 は決まりに任せる（戻した鍵の覚えは、N+2 の保存の中で外した鍵へ移っている。04 §8.1）。
    // Stage 2 published N+2. Reset the wait-time mark and leave N+3 to the rule (the restored-key memory has moved to the removed keys inside the N+2 save, 04 §8.1).
    private void finishStageTwo(){
        forgetRestored();stageTwoFinished=true;log("LAN_ADMIN_RESTORE_STAGE_TWO");
        message="戻した鍵を管理者から外しました。続けて次の版を出します";
    }
    /**
     * 鍵を外した版の窓が開いているか（04 §8.1・§4.5。2026-12-05 の利用者の決定）。手元の最新の版が形式 2 で、自分の管理者の鍵が署名し、
     * 自分の鍵が載っていて、手元にある直前の版の鍵のどれかが最新の版に無いとき true。直前の版を持たないときは false。
     * N+3 を出すと、最新の版は N+3 で鍵は減っていないので false に戻る（何度も出さない）。
     * <p>
     * Whether the window of a version that removed keys is open (04 §8.1 and §4.5, the user's decision of 2026-12-05). True when the latest local version is format 2,
     * is signed by this device's administrator key, lists this device's key, and lacks some key of the directly preceding version held locally. False when that preceding version is not held.
     * After N+3 is published, the latest version is N+3 with no key removed, so it becomes false again (it is not published repeatedly).
     */
    private boolean removalWindowOpen(){
        if(group==null||!group.isAdministrator())return false;
        var latest=group.state.administrators();byte[] own=Crypto.ed25519Public(group.administratorSecret);
        if(latest.format()!=2||latest.version()<1||!latest.hasEntry(own)||!Crypto.equal(latest.signer(),own))return false;
        var previous=group.state.administratorsAt(latest.version()-1);
        if(previous==null)return false;
        for(byte[] key:previous.entries())if(!latest.hasEntry(key))return true;
        return false;
    }
    /**
     * 決まりで次の版（N+3）を出す（04 §8.1）。窓が開いていて、管理の操作をしていないときだけ、核の {@link GroupAdministration#advanceVersion} で
     * 対応を変えずに版を 1 つ進め、保存してから出す。段階 2 のあとも、ふつうの「管理者を外す」のあとも、起動し直したあとも同じ決まりで動く。
     * 保存の前に失敗したら、{@link #WINDOW_RETRY_NANOS} のあとで出し直す。保存のあとに失敗したら、ほかの管理の操作と同じく通信を止める。
     * <p>
     * Publishes the next version (N+3) by rule (04 §8.1). Only when the window is open and no management operation is in progress does it advance the version by one with the core
     * {@link GroupAdministration#advanceVersion}, without changing bindings, save it and publish it. The same rule works after stage 2, after an ordinary "remove an administrator" and after a restart.
     * After a failure before the save, it retries after {@link #WINDOW_RETRY_NANOS}. After a failure after the save, it stops the network as other management operations do.
     */
    private void closeRemovalWindow(){
        // 窓が開いていないなら、段階 2 を終えた印は残さない（あとのふつうの外しの N+3 で、戻した鍵の文を出さない）。
        // When the window is not open, do not keep the stage-2-finished mark (so a later ordinary removal's N+3 does not show the restored-key text).
        if(!removalWindowOpen())stageTwoFinished=false;
        if(endpoint==null||managedSessions==null||!managementActive()||preparation!=null||managementPending!=null||recoveringNetwork
                ||committedNotApplied||storageStopped||!permits(CorePersistenceCoordinator.Operation.ADMINISTRATION)||!removalWindowOpen())return;
        long now=runtime.nanos.getAsLong();
        if(windowRetry&&now>=windowRetryAt&&now-windowRetryAt<WINDOW_RETRY_NANOS)return;
        boolean[] saved={false};long before=group.saveSeq;
        try(var service=administration()){
            var candidate=service.advanceVersion();
            synchronized(managedSessions){saving(()->{
                service.persist(candidate,snapshot->{store.persistenceHooks(group).save(snapshot);saved[0]=true;},value->{});return null;
            });}
        }catch(Exception failure){
            if(saved[0]||group.saveSeq>before){stageTwoFinished=false;stopCommittedPreparation();return;}
            windowRetry=true;windowRetryAt=now;log("LAN_ADMIN_NEXT_VERSION_FAILED");
            message=(stageTwoFinished?"戻した鍵は外しました。":"")+"次の版を出せませんでした。しばらくして自動で出し直します";
            return;
        }
        windowRetry=false;log("LAN_ADMIN_NEXT_VERSION");
        if(stageTwoFinished){stageTwoFinished=false;message="戻した鍵を外し、次の版も出しました";}
    }
    // 段階 2 の待ちの時間を測り直す印を戻す。消去・管理者から外れたとき・段階 2 を終えたときに呼ぶ。
    // 戻した鍵の覚えそのものはメモリでは変えない（保存した形と停止印の照合を合わせるため）。今の状態に合わない覚えは段階 2 の判定（stageTwoKey）で使わず、
    // 次の保存の中で整える（VersionSixStorage: 戻した鍵が一覧から外れたら外した鍵へ移し、自分が管理者から外れたら段階 2 を待つ鍵を忘れる）。
    // Resets the mark that restarts the stage-2 wait time. Called on erase, on removal from the administrators and when stage 2 ends.
    // The restored-key memory itself is not changed in memory (to keep it matching the saved shape and the stop-marker check). Memory that no longer fits the state is not used by the stage-2 check (stageTwoKey)
    // and is tidied inside the next save (VersionSixStorage: when the restored key leaves the list it moves to the removed keys, and when this device leaves the administrators the pending key is forgotten).
    private void forgetRestored(){restoredClock=false;}
    // 段階 2 の対象が変わったら、待ちの時間を測り直す。
    // When the stage-2 target changes, the wait time is measured again.
    private void pruneRestored(){
        if(group==null)return;
        boolean target=stageTwoKey()!=null;
        if(target&&!restoredClock){restoredAt=runtime.nanos.getAsLong();restoredClock=true;}
        else if(!target)restoredClock=false;
    }
    private boolean ownKeyInLatest(){
        return group!=null&&group.isAdministrator()&&group.state.administrators().hasEntry(Crypto.ed25519Public(group.administratorSecret));
    }
    /**
     * 段階 2 で外す鍵（04 §8.1）。自分が管理者で自分の鍵が最新の一覧にあるとき、段階 2 を待つ戻した鍵が一覧にあればそれ、
     * 無ければ外したはずの戻した鍵のうち一覧に戻ったもの（2026-12-05 の利用者の決定 A: 段階 2 をやり直せる）。どれも無ければ null。
     * <p>
     * The key that stage 2 removes (04 §8.1). When this device is an administrator with its key in the latest list: the restored key waiting for stage 2 if it is in the list,
     * otherwise a restored key that should have been removed but is back in the list (the user's decision A of 2026-12-05: stage 2 can be redone). Null if none.
     */
    private byte[] stageTwoKey(){
        if(!ownKeyInLatest())return null;
        var latest=group.state.administrators();byte[] pending=group.restored.key();
        if(pending!=null&&latest.hasEntry(pending))return pending;
        return returnedRestoredKey();
    }
    // 外したはずの戻した鍵のうち、最新の一覧に戻ったもの（古い順の最初）。無ければ null。
    // The first (oldest) removed restored key that is back in the latest list, or null.
    private byte[] returnedRestoredKey(){
        // 外した鍵の覚えが空なら、一覧を見ずに返す（publish のたびに呼ばれる）。
        // When the removed-key memory is empty, return without looking at the list (called on every publish).
        if(group==null||group.restored.removed().isEmpty())return null;
        var latest=group.state.administrators();
        for(byte[] key:group.restored.removed())if(latest.hasEntry(key))return key;
        return null;
    }
    // 自分が管理者で、自分の鍵と段階 2 で外す鍵が最新の一覧にあるときだけ、段階 2 のボタンと文を出す。
    // Show the stage-2 button and text only when this device is an administrator and both its key and the key stage 2 removes are in the latest list.
    private boolean stageTwoReady(){return stageTwoKey()!=null;}
    // 段階 2 の手順（Preparation）が待つ相手と同じ数え方: 認証済みで接続中の相手のうち、証明書を戻した鍵が署名したもの。
    // Same count as the peers the stage-2 procedure (Preparation) waits for: authenticated connected peers whose certificate the restored key signed.
    private int stageTwoPeers(){
        int peers=0;byte[] self=group.id(),target=stageTwoKey();
        if(target==null)return 0;
        for(var peer:endpoint.knownPeers()){
            var certificate=peer.certificate();byte[] id=Crypto.blake2s(certificate.field(0));
            if(!Crypto.equal(id,self)&&managedSessions.verifiedSession(id)!=null&&Crypto.equal(certificate.signer(),target))peers++;
        }
        return peers;
    }
    /**
     * 保存した段階 1 の記録 2 件を、構文と外側の署名を確かめて読む（期限は見ない。期限の切れた記録は DHT が受けない）。読めなければ出さない。
     * <p>
     * Reads the two saved stage-1 records, checking syntax and the outer signature (not the expiry; the DHT refuses expired records). Nothing is published if they cannot be read.
     */
    private static List<io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord> restoredRecords(LanGroup owner){
        var records=new ArrayList<io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord>();
        try{for(byte[] record:owner.restored.records())records.add(io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord.verifyStructure(record,owner.groupId));}
        catch(RuntimeException invalid){return List.of();}
        return records;
    }
    private String stageTwoText(){
        if(!stageTwoReady()||endpoint==null||managedSessions==null)return "";
        long waited=runtime.nanos.getAsLong()-restoredAt;
        return "\n段階 2 を待っています。"+STAGE_TWO_PEERS+stageTwoPeers()+" 件"
                +(waited<0||waited>=STAGE_TWO_WAIT_NANOS?"\n待ちの上限（600 秒）を過ぎました。段階 2 へ進むを押してください":"");
    }
    // 一覧に、新しい鍵が自分の身元に BOUND で載っているか。
    // Whether the list holds the new key BOUND to this device's identity.
    private boolean restoredKeyBound(AdminRecords.Record list,AdminRestore.Result result){
        byte[] secret=result.newAdministratorSecret();
        try{
            var binding=list.binding(Crypto.ed25519Public(secret));
            return binding!=null&&binding.state()==AdminBinding.State.BOUND&&Crypto.equal(binding.memberId(),group.id());
        }finally{Crypto.wipe(secret);}
    }
    private void saveRestored(AdminRestore.Result result,byte[] key)throws Exception{
        var service=incoming();boolean[] saved={false};long before=group.saveSeq;
        try{
            var candidate=service.received(result.administrators(),group.state.revocations());
            // 受け入れた結果に新しい鍵が自分の身元で載っていなければ（別の N+1 に負けたなど）、秘密を保存せずに断る。
            // If the accepted result does not hold the new key bound to our identity (for example another N+1 won), refuse without saving the secret.
            if(!restoredKeyBound(candidate.administrators(),result))throw new Unavailable(RESTORE_UNAVAILABLE);
            // 新しい鍵の秘密と N+1 を同じ保存に入れる。状態に入れるのは保存のあと（AdminState.applyCandidate）。
            // Put the new key's secret and N+1 in the same save. The state takes them only after the save (AdminState.applyCandidate).
            // 戻した鍵の公開鍵と段階 1 の記録 2 件も、同じ保存に入れる（起動し直しても段階 2 へ進める。04 §8.1）。保存に失敗したら覚えを戻す。
            // The restored key's public key and the two stage-1 records go into the same save (stage 2 stays possible after a restart, 04 §8.1). The memory is put back if the save fails.
            var memory=group.restored.withPending(key,List.of(result.latestRecord().encode(),result.historyRecord().encode()));
            synchronized(managedSessions){saving(()->{
                service.persist(candidate,snapshot->{
                    byte[] secret=result.newAdministratorSecret();var previous=group.restored;long sequence=group.saveSeq;
                    group.restored=memory;
                    // 保存が確定したあとの失敗では、覚えを戻さない（保存した形と合わせる）。
                    // After a failure following the committed save, the memory is not put back (it must match the saved shape).
                    try{store.saveMembership(group,snapshot,secret);saved[0]=true;}
                    catch(Exception failure){if(group.saveSeq==sequence)group.restored=previous;throw new IllegalStateException("戻しを保存できません");}
                    finally{Crypto.wipe(secret);}
                },value->{});return null;
            });}
            if(!restoredKeyBound(group.state.administrators(),result))throw new IllegalStateException("戻しを適用できません");
        }catch(Exception failure){
            if(saved[0]||group.saveSeq>before){committedNotApplied=true;storageStopped=true;reconnect.stop();throw new IllegalStateException("戻しを完了できません");}
            throw new Unavailable(RESTORE_UNAVAILABLE);
        }
        Crypto.wipe(group.administratorSecret);group.administratorSecret=result.newAdministratorSecret();
        // 一般メンバーとして作った管理操作を捨て、新しい鍵で作り直させる。
        // Drop the administration made as an ordinary member so that it is rebuilt with the new key.
        clearAdministration();
        restoredAt=runtime.nanos.getAsLong();restoredClock=true;
        refreshManagement=true;log("LAN_ADMIN_RESTORED");
        message="管理者の鍵を戻しました。名簿がそろったら、段階 2 へ進むを押してください";
    }
    // 控えを出せないときの固定文（04 §8.1）。
    // Fixed text when the backup cannot be shown (04 §8.1).
    static final String BACKUP_UNAVAILABLE="管理者の鍵の控えを出せません";
    /**
     * 管理者の鍵の控えを QR の画素にして、秘密の窓へ出す（第14段。04 §8.1）。出せるのは一覧に BOUND で載る自分の鍵だけ（核の {@link AdminKeyBackup#export}）。
     * 控えの文字列はこのメソッドの中だけで使い、記録・状態の文・main には画素だけを渡す。状態の文は、画面に出したあとで変える。
     * <p>
     * Turns the administrator key backup into QR pixels and shows it in a secure window (stage 14, 04 §8.1). Only one's own key listed as BOUND can be exported (core {@link AdminKeyBackup#export}).
     * The backup string is used only inside this method, and only the pixels reach the log, the status text and main. The status text changes only after it is on screen.
     *
     * @param ticket 押した画面の札。The ticket of the screen that was pressed.
     * @param imageSide 画像の一辺。The side of the image.
     */
    void showAdminBackup(Ticket ticket,int imageSide){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(group==null||!group.isAdministrator())throw new Unavailable(BACKUP_UNAVAILABLE);
        byte[] pixels;
        try{pixels=InvitationQr.encodeText(AdminKeyBackup.export(group.administratorSecret,group.state.administrators(),group.id()),imageSide);}
        catch(IllegalArgumentException|com.google.zxing.WriterException refused){throw new Unavailable(BACKUP_UNAVAILABLE);}
        long epoch=generation.get();
        main.accept(()->{
            boolean shown=false;
            try{
                if(stopped||epoch!=generation.get()||!accepts(ticket))return;
                ui.adminBackupQr(pixels);shown=true;log("LAN_ADMIN_BACKUP_SHOWN");
            }finally{Crypto.wipe(pixels);}
            if(shown)enqueue(()->{if(epoch==generation.get()){message="管理者の鍵の控えを表示しました。60秒で消えます";publish();}});
        });
    });}
    // メンバーを探す QR の固定文（04 §5.2）。番地・鍵・識別子は文に入れない。
    // Fixed texts for the peer discovery QR code (04 §5.2). Addresses, keys and identifiers are never put in the texts.
    static final String PEER_QR_SHOWN="メンバーを探す QR を表示しました";
    static final String PEER_QR_UNAVAILABLE="メンバーを探す QR を出せません。Wi-Fi につないで、通信を始めてください";
    static final String PEER_STARTED="メンバーの QR の相手と握手しています";
    static final String PEER_CONNECTED="メンバーの QR の相手とつながりました";
    static final String PEER_FAILED="メンバーの QR の相手とつながりませんでした";
    static final String PEER_ALREADY="メンバーの QR の相手とは、すでにつながっています";
    static final String PEER_REFUSED="この QR ではメンバーを探せません";
    static final String PEER_UNAVAILABLE="今はメンバーを探せません。しばらくしてから、もう一度読んでください";
    // QR で握手を始めた相手と、そのときの DHT。結果を一度だけ文に出す。
    // The peer whose handshake was started from a QR code, and the DHT at that time. The result is shown once.
    private byte[] peerTarget;
    private LanDht peerDht;
    /**
     * メンバーを探す QR を出す（04 §5.2）。中身は今の Wi-Fi の番地・UDP の口・握手の鍵・身元の公開鍵・グループ ID で、署名はない。
     * Wi-Fi の番地が無いときや通信が止まっているときは出さずに固定文を出す。文字列はこのメソッドの中だけで使い、画素だけを渡す。
     * <p>
     * Shows the peer discovery QR code (04 §5.2). It holds the current Wi-Fi address, the UDP port, the handshake key, the identity public key and the group ID, with no signature.
     * Without a Wi-Fi address, or while the endpoint is stopped, it shows a fixed text instead. The string is used only inside this method, and only the pixels are handed on.
     *
     * @param ticket 押した画面の札。The ticket of the screen that was pressed.
     * @param imageSide 画像の一辺。The side of the image.
     */
    void showPeerQr(Ticket ticket,int imageSide){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        LanRuntime.Link selected=selection();
        if(selected==null||group==null||endpoint==null||bound==null||!bound.same(selected))throw new Unavailable(PEER_QR_UNAVAILABLE);
        byte[] pixels;
        // 身元と握手の鍵は、相手が握手で確かめる自分の証明書の値を使う（項目 0 が身元、1 が握手の鍵）。
        // The identity and handshake keys come from this device's certificate, which the peer checks in the handshake (field 0 is the identity, 1 the handshake key).
        try{pixels=InvitationQr.encodeText(new PeerContact(bound.address().getAddress(),store.port(),group.certificate.field(1),
                group.certificate.field(0),group.groupId).encode(),imageSide);}
        catch(IllegalArgumentException|com.google.zxing.WriterException refused){throw new Unavailable(PEER_QR_UNAVAILABLE);}
        long epoch=generation.get();
        main.accept(()->{
            boolean shown=false;
            try{
                if(stopped||epoch!=generation.get()||!accepts(ticket))return;
                ui.peerQr(pixels);shown=true;log("LAN_PEER_QR_SHOWN");
            }finally{Crypto.wipe(pixels);}
            if(shown)enqueue(()->{if(epoch==generation.get()){message=PEER_QR_SHOWN;publish();}});
        });
    });}
    /**
     * カメラで読んだメンバーを探す QR の相手へ握手を始める（04 §5.2）。値は手がかりにだけ使う。グループ ID が違うもの・IPv4 でないもの・
     * 同じサブネットの別の端末でない番地・自分・失効した相手は、何も送らずに断る。相手は核の握手と証明書で確かめ、証明書の身元と握手の鍵が
     * QR の値と違えば核が表に入れない。読んだ相手は揮発の相手で、保存した相手は変えない。
     * <p>
     * Starts a handshake toward the peer of a peer discovery QR code read by the camera (04 §5.2). The values are used only as hints. A different group ID,
     * a non-IPv4 address, an address that is not another device on the same subnet, itself and revoked peers are refused without sending anything.
     * The core's handshake and certificate check the peer; if the certificate's identity or handshake key differs from the QR values, the core does not add it.
     * The peer read is a volatile peer, and the stored peer is unchanged.
     *
     * @param contact 読んだ値。The values read.
     * @param ticket 読んだ画面の札。The ticket of the screen that read it.
     */
    void findPeer(PeerContact contact,Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireWifi();requireGroup();
        if(group==null||endpoint==null||dht==null||!dht.active())throw new Unavailable(PEER_UNAVAILABLE);
        byte[] groupId=contact.groupId(),address=contact.address(),identity=contact.identityPublicKey(),handshake=contact.handshakePublicKey(),id=null;
        try{
            if(!Crypto.equal(groupId,group.groupId)||address.length!=4){log("LAN_PEER_QR_REFUSED");throw new Unavailable(PEER_REFUSED);}
            id=Crypto.blake2s(identity);
            if(endpoint.isEstablished(id)){message=PEER_ALREADY;return;}
            // 核や DHT が配列を持ち続けることがあるので、写しを渡す（このあと元を消すため）。
            // The core or the DHT may keep the arrays, so pass copies (the originals are wiped below).
            LanDht.ContactStart started=dht.startContact(id.clone(),handshake.clone(),address.clone(),contact.udpPort());
            if(started==LanDht.ContactStart.REFUSED){log("LAN_PEER_QR_REFUSED");throw new Unavailable(PEER_REFUSED);}
            if(started!=LanDht.ContactStart.STARTED)throw new Unavailable(PEER_UNAVAILABLE);
            Crypto.wipe(peerTarget);peerTarget=id.clone();peerDht=dht;
            message=PEER_STARTED;log("LAN_PEER_QR_STARTED");
        }finally{Crypto.wipe(id);Crypto.wipe(groupId);Crypto.wipe(address);Crypto.wipe(identity);Crypto.wipe(handshake);}
    });}
    /**
     * QR で始めた握手の結果を一度だけ文に出す。DHT が変わったら黙って忘れる。
     * <p>
     * Shows the result of a QR-started handshake once; forgets it silently if the DHT changed.
     */
    private void pollPeerContact(){
        if(peerTarget==null)return;
        if(endpoint==null||dht==null||dht!=peerDht){forgetPeerTarget();return;}
        if(endpoint.isEstablished(peerTarget)){message=PEER_CONNECTED;log("LAN_PEER_QR_CONNECTED");forgetPeerTarget();}
        else if(!dht.contactPending(peerTarget)){message=PEER_FAILED;log("LAN_PEER_QR_FAILED");forgetPeerTarget();}
    }
    private void forgetPeerTarget(){Crypto.wipe(peerTarget);peerTarget=null;peerDht=null;}
    private GroupAdministration administration(){
        boolean legacyMember=group.certificate.format()==1&&!group.state.administrators().hasAdminBindings()
                &&group.state.administrators().entries().size()==1&&!group.isAdministrator()&&group.peerCertificate!=null;
        var value=legacyMember?GroupAdministration.fromSaved(group.state,group.certificate,group.identitySecret,group.handshakeSecret,
                group.administratorSecret,clock,runtime.nanos,random,group.peerCertificate)
                :new GroupAdministration(group.state,group.certificate,group.identitySecret,group.handshakeSecret,
                group.administratorSecret,clock,runtime.nanos,random);
        try{
            if(group.management!=null){
                if(!legacyMember||!group.management.legacyAdministratorBasis.isEmpty())value.restoreLegacyAdministratorBasis(group.management.legacyAdministratorBasis);
                if(value.isAdministrator())value.directory().restoreSnapshot(group.management.roster);
            }
            if(value.isAdministrator()){
                value.directory().saved(group.certificate);
                if(group.peerCertificate!=null)value.directory().saved(group.peerCertificate);
                if(endpoint!=null)for(var peer:endpoint.knownPeers())value.directory().saved(peer.certificate());
            }
            return value;
        }catch(RuntimeException failure){value.close();throw failure;}
    }
    private int unknownCount(){
        if(group==null||!group.isAdministrator()||group.state.administrators().bindings().stream().noneMatch(b->b.state()==AdminBinding.State.UNKNOWN))return 0;
        var list=group.state.administrators();
        // 対応の入力が同じ間は件数を再利用し、表示のたびに署名検査を繰り返さない。
        // Reuse the count while binding inputs are unchanged, avoiding signature checks on every render.
        if(unknownOwner==group&&unknownList==list&&unknownLocal==group.certificate&&unknownSecret==group.administratorSecret)return unknowns;
        try(var value=new GroupAdministration(group.state,group.certificate,group.identitySecret,group.handshakeSecret,
                group.administratorSecret,clock,runtime.nanos,random)){
            int count=(int)value.bindings().stream().filter(b->b.state()==AdminBinding.State.UNKNOWN).count();
            unknownOwner=group;unknownList=list;unknownLocal=group.certificate;unknownSecret=group.administratorSecret;unknowns=count;
            return count;
        }
        catch(RuntimeException unavailable){return 0;}
    }
    void removeUnknown(Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(endpoint==null||managedSessions==null||preparation!=null)throw new Unavailable("今は操作できません");
        beginPreparation(ticket,0,false);
        var token=confirmation;int count=unknownCount();
        main.accept(()->{if(accepts(ticket)&&confirmation==token)ui.confirmUnknown(token,count);});
    });}
    void confirmUnknown(Object token){submit(()->{
        // 古い確認は無視し、進行中の操作と成功の表示を保つ。
        // Ignore stale confirmations, preserving active work and its success message.
        if(token==null||token!=confirmation||preparation==null)return;
        if(!preparationCurrent()){
            cancelPreparation();throw new Unavailable("確認の条件が変わりました。操作を取り消しました");
        }
        confirmation=null;
        try{preparation.begin();}
        catch(RuntimeException failure){cancelPreparation();message="操作を取り消しました。切り替えを始められません";return;}
        managementBusy=true;pollPreparation();
    });}
    void cancelManagement(){enqueue(()->{cancelPreparation();message="操作を取り消しました";publish();});}
    private static final String ROTATION_NOTICE="新しい鍵で接続し直します。古い鍵の接続は、入れ替え後も最大180秒残ります。鍵の入れ替えは、手動操作と自動の統合を合わせて5秒に1回までです。";
    void rotateKey(Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(endpoint==null||managedSessions==null||!managementActive()||preparation!=null||managementPending!=null
                ||group==null||!group.isAdministrator()||!permits(CorePersistenceCoordinator.Operation.ADMINISTRATION))
            throw new Unavailable("今は操作できません");
        var next=new ManagementPending(ticket,generation.get(),group);managementPending=next;
        main.accept(()->{if(managementPending==next&&accepts(ticket))ui.confirmManagement(next.token,"グループの鍵を入れ替えますか",
                ROTATION_NOTICE+"受け取れなかった相手には、新しい招待が必要になることがあります。");});
    });}
    void namePeer(Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(group==null||!group.isAdministrator()||endpoint==null||managedSessions==null||!managementActive()||preparation!=null||managementPending!=null)
            throw new Unavailable("今は操作できません");
        var next=new ManagementPending(ticket,generation.get(),group);next.step=ManagementStep.NAMING_WAIT;next.naming=true;
        next.baseline.putAll(connectedUnnamed());next.namingCandidates=new NamingCandidates(next.baseline);managementPending=next;
        Object token=next.token;main.accept(()->{if(managementPending==next&&accepts(ticket))ui.namingWait(token);});
    });}
    private GroupAdministration incoming(){
        if(incomingAdministration!=null&&!Arrays.equals(incomingAdministration.certificate().encode(),group.certificate.encode())){
            incomingAdministration.close();incomingAdministration=null;administrationRequests.clear();outboundAdministration=null;
        }
        if(incomingAdministration==null)incomingAdministration=administration();return incomingAdministration;
    }
    void requestAdministration(Ticket ticket){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(group==null||group.isAdministrator()||endpoint==null||managedSessions==null||preparation!=null||managementPending!=null
                ||!managementActive()||group.certificate.format()!=2)throw new Unavailable("今は操作できません");
        var eligible=eligibleAdministrators();
        if(eligible.size()!=1)throw new Unavailable("接続中の依頼できる管理者が1人だけのときに押してください");
        var next=new ManagementPending(ticket,generation.get(),group);next.step=ManagementStep.REQUEST;next.target=eligible.get(0);
        next.targetSession=managedSessions.sessionId(Crypto.blake2s(next.target.field(0)));managementPending=next;
        showManagement(next,"管理者の権限をリクエストしますか","接続中の管理者1人に依頼を送ります。管理者が認めて保存するまで権限は増えません。");
    });}
    private List<AdminRecords.Record> eligibleAdministrators(){
        var eligible=new ArrayList<AdminRecords.Record>();
        try(var service=administration()){
            for(var peer:endpoint.knownPeers()){
                var cert=peer.certificate();byte[] id=Crypto.blake2s(cert.field(0));
                if(managedSessions.verifiedSession(id)==null)continue;
                boolean bound=service.bindings().stream().anyMatch(b->b.state()==AdminBinding.State.BOUND
                        &&Crypto.equal(b.memberId(),id)&&Crypto.equal(b.identityKey(),cert.field(0)));
                if(bound)eligible.add(cert);
            }
        }
        return eligible;
    }
    private static String identity(AdminRecords.Record cert){return Base64.getEncoder().encodeToString(cert.field(0));}
    private static String memberName(byte[] id){return Base64.getEncoder().encodeToString(id);}
    private List<byte[]> authorityKeys(AdminRecords.Record cert){
        byte[] id=Crypto.blake2s(cert.field(0));var keys=new ArrayList<byte[]>();
        for(var binding:group.state.administrators().bindings())if(binding.state()==AdminBinding.State.BOUND
                &&Crypto.equal(binding.memberId(),id)&&Crypto.equal(binding.identityKey(),cert.field(0)))keys.add(binding.administratorKey());
        return keys;
    }
    void chooseManagement(Ticket ticket,ManagementAction action){submit(()->{
        requireTicket(ticket);requireReady();requireGroup();
        if(group==null||!group.isAdministrator()||endpoint==null||managedSessions==null||!managementActive()||preparation!=null||managementPending!=null)
            throw new Unavailable("今は操作できません");
        var next=new ManagementPending(ticket,generation.get(),group);next.step=ManagementStep.CHOOSE;next.action=action;
        var labels=next.aliases;var choices=new ArrayList<NamedChoice>();
        try(var service=administration()){
            for(byte[] bytes:service.directory().snapshot()){
                var cert=AdminRecords.decode(bytes);String label=labels.get(identity(cert));byte[] id=Crypto.blake2s(cert.field(0));
                if(label==null||Crypto.equal(id,group.id())||persistence.isRevoked(id))continue;
                boolean connected=managedSessions.verifiedSession(id)!=null,bound=!authorityKeys(cert).isEmpty();
                if(action==ManagementAction.REMOVE&&!bound)continue;
                if(action==ManagementAction.REVOKE&&(bound||unknownCount()!=0))continue;
                if((action==ManagementAction.OFFER||action==ManagementAction.APPROVE)&&(!connected||bound||cert.format()!=2))continue;
                if(action==ManagementAction.APPROVE&&!administrationRequests.containsKey(memberName(id)))continue;
                Object token=new Object();next.choices.put(token,cert);choices.add(new NamedChoice(token,label));
            }
        }
        if(choices.isEmpty())throw new Unavailable("呼び名を付けた操作できる相手がいません");
        managementPending=next;Object token=next.token;List<NamedChoice> displayed=List.copyOf(choices);
        main.accept(()->{if(managementPending==next&&accepts(ticket))ui.chooseManagement(token,"呼び名で相手を選んでください",displayed);});
    });}
    private void showManagement(ManagementPending value,String title,String text){
        Object token=value.token;main.accept(()->{if(managementPending==value&&value.token==token&&accepts(value.ticket))ui.confirmManagement(token,title,text);});
    }
    void selectManagement(Object token,Object choice){submit(()->{
        var value=managementPending;if(value==null||value.step!=ManagementStep.CHOOSE||token!=value.token)return;
        if(!managementCurrent(value)){cancelPreparation();message="確認の条件が変わりました。操作を取り消しました";return;}
        var target=value.choices.get(choice);if(target==null)return;value.target=target;value.label=value.aliases.get(identity(target));
        value.targetSession=managedSessions.sessionId(Crypto.blake2s(target.field(0)));
        value.token=new Object();value.step=ManagementStep.ACTION;
        if(value.action==ManagementAction.RENAME){value.step=ManagementStep.LABEL_INPUT;Object input=value.token;
            main.accept(()->{if(managementPending==value&&value.token==input&&accepts(value.ticket))ui.inputLabel(input);});return;}
        if(value.action==ManagementAction.REMOVE){
            var keys=authorityKeys(target);if(keys.isEmpty()||keys.size()>=group.state.administrators().entries().size()){
                cancelPreparation();message="最後の管理者は外せません";return;
            }
            managementPending=null;
            try{beginPreparation(value.ticket,0,false,keys,false);removalBasis=value;individualRemoval=true;}
            catch(RuntimeException failure){cancelPreparation();message="今は操作できません。操作を取り消しました";return;}
            Object confirmationToken=confirmation;int online=preparation.preparation.incomplete();int offline=0;
            for(var entry:preparation.administration.directory().validRecipients())if(keys.stream().anyMatch(k->Crypto.equal(k,entry.certificate().signer()))
                    &&!Crypto.equal(entry.memberId(),group.id())&&managedSessions.verifiedSession(entry.memberId())==null)offline++;
            String text=value.label+"\n接続中で切り替えを待つ相手: "+online+" 件。今は更新できない相手: "+offline+" 件。";
            main.accept(()->{if(confirmation==confirmationToken&&accepts(value.ticket))ui.confirmManagement(confirmationToken,"管理者から外しますか",text);});return;
        }
        if(value.action==ManagementAction.APPROVE||value.action==ManagementAction.OFFER)
            value.targetSession=managedSessions.sessionId(Crypto.blake2s(target.field(0)));
        String title=value.action==ManagementAction.REVOKE?"メンバーを取り消して鍵を入れ替えますか":
                value.action==ManagementAction.APPROVE?"管理者の依頼を認めますか":"管理者にしますか";
        String text=value.label+(value.action==ManagementAction.REVOKE?
                "\n必ずグループの鍵を入れ替えます。同じ身元では戻れません。相手は消去され、戻るには新しい身元と招待が必要です。"+ROTATION_NOTICE:"\n対象: 1 件。保存してから管理者の権限を付けます。");
        showManagement(value,title,text);
    });}
    private Map<String,byte[]> connectedUnnamed(){
        var result=new HashMap<String,byte[]>();if(endpoint==null||group==null)return result;
        var labels=group.management==null?Map.<String,String>of():group.management.aliases;
        for(var peer:endpoint.knownPeers()){
            var cert=peer.certificate();String identity=Base64.getEncoder().encodeToString(cert.field(0));
            var session=managedSessions.verifiedSession(Crypto.blake2s(cert.field(0)));
            if(session!=null&&!labels.containsKey(identity))result.put(identity,session.sessionId());
        }
        return result;
    }
    private void pollNaming(){
        var next=managementPending;if(next==null||!next.naming)return;
        var current=next.namingCandidates.observe(connectedUnnamed());
        if(current.size()>1||(next.target!=null&&(current.size()!=1||!current.containsKey(Base64.getEncoder().encodeToString(next.target.field(0)))))){
            cancelPreparation();message="もう一度、相手に切断して接続し直してもらってください";return;
        }
        if(next.step!=ManagementStep.NAMING_WAIT||current.size()!=1)return;
        String identity=current.keySet().iterator().next();
        for(var peer:endpoint.knownPeers())if(identity.equals(Base64.getEncoder().encodeToString(peer.certificate().field(0)))){
            next.target=peer.certificate();next.targetSession=current.get(identity);next.step=ManagementStep.NAMING_CONFIRM;next.token=new Object();
            Object token=next.token;main.accept(()->{if(managementPending==next&&next.token==token&&accepts(next.ticket))
                ui.confirmManagement(token,"接続し直した相手に呼び名を付けますか","対象: 1 件。本人に接続し直してもらったことを確かめてください。この方法は、暗号で本人の身元を保証するものではありません。");});
            break;
        }
    }
    void setLabel(Object token,String label){submit(()->{
        pollNaming();
        var value=managementPending;if(value==null||value.step!=ManagementStep.LABEL_INPUT||token!=value.token)return;
        if(!managementCurrent(value)){cancelPreparation();message="確認の条件が変わりました。操作を取り消しました";return;}
        try{LocalLabels.validate(label);for(var entry:value.aliases.entrySet())if(!entry.getKey().equals(identity(value.target))&&entry.getValue().equals(label))throw new IllegalArgumentException();}
        catch(IllegalArgumentException invalid){message=LocalLabels.INVALID;
            main.accept(()->{if(managementPending==value&&token==value.token&&accepts(value.ticket))ui.inputLabel(token);});return;}
        value.label=label;value.step=ManagementStep.LABEL_SAVE;value.token=new Object();Object confirmationToken=value.token;
        main.accept(()->{if(managementPending==value&&value.token==confirmationToken&&accepts(value.ticket))
            ui.confirmManagement(confirmationToken,"呼び名を保存しますか",label+"\nこの端末の中だけで使います。");});
    });}
    private boolean managementActive(){return dht!=null&&dht.active();}
    private boolean managementCurrent(ManagementPending value){
        return value!=null&&group==value.owner&&endpoint!=null&&managementActive()&&value.generation==generation.get()
                &&accepts(value.ticket)&&group.keyVersion==value.keyVersion
                &&Arrays.equals(value.localCertificate,group.certificate.encode())
                &&Arrays.equals(value.basis,group.state.administrators().encode())
                &&Arrays.equals(value.revocations,group.state.revocations().encode())
                &&value.aliases.equals(group.management==null?Map.of():group.management.aliases)
                &&targetSessionCurrent(value)
                &&(value.step==ManagementStep.REQUEST?!group.isAdministrator():group.isAdministrator()&&group.state.administrators().hasEntry(Crypto.ed25519Public(group.administratorSecret)))
                &&targetCertificateCurrent(value)
                &&permits(CorePersistenceCoordinator.Operation.ADMINISTRATION);
    }
    private boolean targetSessionCurrent(ManagementPending value){
        if(value.target==null)return true;
        byte[] peer=Crypto.blake2s(value.target.field(0)),session=managedSessions.sessionId(peer);
        // この準備が保存した証明書だけを、新しい接続へ引き継ぐ。
        // Carry only a certificate saved by this preparation into the new connection.
        if(value==removalBasis&&value.targetReplacement!=null){
            var current=managedSessions.peerCertificate(peer);
            if(session!=null&&current!=null&&Arrays.equals(current.encode(),value.targetReplacement.encode())){
                value.target=value.targetReplacement;value.targetReplacement=null;value.targetSession=session;
            }else if(session==null)return true;
        }
        return (value!=removalBasis&&value.targetSession==null)||Arrays.equals(value.targetSession,session);
    }
    private boolean targetCertificateCurrent(ManagementPending value){
        if(value.target==null)return true;
        byte[] peer=Crypto.blake2s(value.target.field(0));
        var current=managedSessions.peerCertificate(peer);
        if(current!=null&&!Arrays.equals(current.encode(),value.target.encode())
                &&(value.targetReplacement==null||!Arrays.equals(current.encode(),value.targetReplacement.encode())))return false;
        if(group.management!=null)for(byte[] bytes:group.management.roster){
            var saved=AdminRecords.decode(bytes);
            if(Crypto.equal(saved.field(0),value.target.field(0))&&saved.issuedAt()>value.target.issuedAt()
                    &&(value.targetReplacement==null||!Arrays.equals(saved.encode(),value.targetReplacement.encode())))return false;
        }
        return true;
    }
    void confirmManagement(Object token){submit(()->{
        if(token!=null&&token==confirmation&&preparation!=null){confirmUnknown(token);return;}
        pollNaming();
        var value=managementPending;if(value==null||token!=value.token)return;
        if(!managementActive()){cancelPreparation();message="今は操作できません。操作を取り消しました";return;}
        if(!managementCurrent(value)){cancelPreparation();message="確認の条件が変わりました。操作を取り消しました";return;}
        if(value.step==ManagementStep.NAMING_CONFIRM){
            value.step=ManagementStep.LABEL_INPUT;value.token=new Object();Object inputToken=value.token;
            main.accept(()->{if(managementPending==value&&value.token==inputToken&&accepts(value.ticket))ui.inputLabel(inputToken);});return;
        }
        if(value.step==ManagementStep.LABEL_SAVE){
            managementPending=null;main.accept(ui::hideManagementConfirmation);
            var labels=new TreeMap<>(value.aliases);labels.put(Base64.getEncoder().encodeToString(value.target.field(0)),value.label);
            long before=group.saveSeq;
            try(var administration=administration()){
                administration.directory().saved(value.target);
                synchronized(managedSessions){synchronized(administration){saving(()->{store.saveDirectory(group,administration.directory(),labels);return null;});}}
                message="呼び名を保存しました";
            }catch(Exception failure){if(group.saveSeq>before)stopCommittedPreparation();else message="呼び名を保存できませんでした";}
            return;
        }
        if(value.step==ManagementStep.REQUEST){
            var eligible=eligibleAdministrators();
            if(eligible.size()!=1||!Arrays.equals(eligible.get(0).encode(),value.target.encode())){
                cancelPreparation();message="依頼できる管理者の人数か相手が変わりました。操作を取り消しました";return;
            }
            managementPending=null;main.accept(ui::hideManagementConfirmation);
            try{
                outboundAdministration=incoming().request(managedSessions,Crypto.blake2s(value.target.field(0)));
                sendAdministration(Crypto.blake2s(value.target.field(0)),value.targetSession,outboundAdministration);
                message="管理者の権限をリクエストしました";
            }catch(RuntimeException failure){clearAdministration();message="リクエストを送れませんでした";}
            return;
        }
        if(value.step==ManagementStep.ACTION&&(value.action==ManagementAction.APPROVE||value.action==ManagementAction.OFFER)){
            byte[] peer=Crypto.blake2s(value.target.field(0));
            try{
                if(value.action==ManagementAction.OFFER){
                    value.step=ManagementStep.OFFER_WAIT;value.token=new Object();managementBusy=true;main.accept(ui::hideManagementConfirmation);
                    value.offerBegan=runtime.nanos.getAsLong();
                    sendAdministration(peer,value.targetSession,incoming().offer(managedSessions,peer));message="相手の確認を待っています";
                }else{approveAdministration(peer);cancelPreparation();}
            }catch(Exception failure){cancelPreparation();message="付与を完了できませんでした";}
            return;
        }
        if(value.step!=ManagementStep.ROTATE&&(value.step!=ManagementStep.ACTION||value.action!=ManagementAction.REVOKE))return;
        managementPending=null;main.accept(ui::hideManagementConfirmation);
        KeyRotationCoordinator.Result result;
        long before=group.saveSeq;
        try{synchronized(managedSessions){result=dht.manualRotation(value.action==ManagementAction.REVOKE?List.of(Crypto.blake2s(value.target.field(0))):List.of());}}
        catch(RuntimeException failure){
            if(group.saveSeq>before||persistence.stopReason()==CorePersistenceCoordinator.StopReason.COMMITTED_NOT_APPLIED)stopCommittedPreparation();
            else{cancelPreparation();message="今は操作できません。操作を取り消しました";}
            return;
        }
        if(persistence.stopReason()==CorePersistenceCoordinator.StopReason.COMMITTED_NOT_APPLIED){stopCommittedPreparation();return;}
        message=result==KeyRotationCoordinator.Result.PUBLISHED?(value.action==ManagementAction.REVOKE?"メンバーを取り消し、グループの鍵を入れ替えました":"グループの鍵を入れ替えました"):
                result==KeyRotationCoordinator.Result.TOO_EARLY?"しばらく待ってから押してください":"入れ替えを完了できませんでした";
    });}
    private void beginPreparation(Ticket ticket,int side,boolean invitation)throws Exception {
        beginPreparation(ticket,side,invitation,null,true);
    }
    private void beginPreparation(Ticket ticket,int side,boolean invitation,List<byte[]> selected,boolean allUnknown)throws Exception {
        if(managementPending!=null)throw new Unavailable("今は操作できません");
        var value=administration();
        try{
            var removed=new ArrayList<byte[]>();
            if(selected!=null)removed.addAll(selected);
            else if(!invitation)for(var binding:value.bindings())if(binding.state()==AdminBinding.State.UNKNOWN)removed.add(binding.administratorKey());
            preparation=new AdministrationPreparation(value,managedSessions,removed,invitation,allUnknown,new AdministrationPreparation.Port(){
                public void own(AdminRecords.Record certificate){
                    boolean[] saved={false};
                    try{
                        saving(()->{boolean changed=store.saveLocalRenewal(group,certificate);saved[0]=changed;return changed;});
                        endpoint.updateLocalCertificate(certificate);
                        if(removalBasis!=null)removalBasis.localCertificate=certificate.encode();
                    }catch(Exception failure){
                        if(saved[0])stopCommittedPreparation();
                        throw new IllegalStateException("証明書を保存できません");
                    }
                }
                public void issued(AdminRecords.Record certificate){
                    try{
                        var directory=new MemberDirectory(group.state);
                        if(group.management!=null)directory.restoreSnapshot(group.management.roster);
                        directory.saved(group.certificate);directory.saved(certificate);
                        saving(()->{store.saveDirectory(group,directory,group.management==null?Map.of():group.management.aliases);return null;});
                        if(removalBasis!=null&&Crypto.equal(certificate.field(0),removalBasis.target.field(0)))removalBasis.targetReplacement=certificate;
                    }catch(Exception failure){throw new IllegalStateException("証明書を保存できません");}
                }
                public void send(byte[] peer,RenewalMessage message){
                    byte[] session=endpoint.sessionId(peer),wire=message.encode();
                    try{if(session!=null)endpoint.sendIfSession(peer,session,wire,CorePersistenceCoordinator.Operation.RENEWAL);}
                    finally{Crypto.wipe(session);Crypto.wipe(wire);}
                }
                public void commit(GroupAdministration.Preparation prepared,GroupAdministration.Candidate candidate){
                    boolean[] saved={false};var sessions=managedSessions;
                    try{
                        // sessions → 管理操作 → AdminState の順を守り、端点の定期処理との逆順を防ぐ。
                        // Lock sessions, then administration, then AdminState to avoid inversion with endpoint polling.
                        synchronized(sessions){
                            if(removalBasis!=null&&!managementCurrent(removalBasis))throw new Unavailable("確認の条件が変わりました");
                            saving(()->{
                                prepared.publish(candidate,snapshot->{store.persistenceHooks(group).save(snapshot);saved[0]=true;},c->{});
                                return null;
                            });
                        }
                    }catch(Exception failure){
                        if(saved[0])stopCommittedPreparation();
                        throw new IllegalStateException("管理者の一覧を保存できません");
                    }
                }
            });
        }catch(RuntimeException failure){value.close();throw new Unavailable("最後の管理者を外すか、切り替えの条件を満たさない操作はできません");}
        preparationTicket=ticket;preparationGeneration=generation.get();preparationBasis=group.state.administrators().encode();
        preparingInvitation=invitation;invitationSide=side;confirmation=invitation?null:new Object();
        if(invitation){
            managementBusy=true;
            try{preparation.begin();message="形式の切り替えを待っています";pollPreparation();}
            catch(RuntimeException failure){cancelPreparation();throw new Unavailable("招待を止めました。形式の切り替えを確かめてください");}
        }
    }
    private boolean preparationCurrent(){
        return preparation!=null&&group!=null&&endpoint!=null&&preparationGeneration==generation.get()
                &&accepts(preparationTicket)&&Arrays.equals(preparationBasis,group.state.administrators().encode())
                &&(removalBasis==null||managementCurrent(removalBasis))
                &&group.isAdministrator()&&group.state.administrators().hasEntry(Crypto.ed25519Public(group.administratorSecret))
                &&permits(CorePersistenceCoordinator.Operation.ADMINISTRATION);
    }
    private void pollPreparation()throws Exception {
        if(preparation==null)return;
        boolean invitation=preparingInvitation;
        if(!preparationCurrent()){
            cancelPreparation();message=invitation?"招待を止めました。確認の条件が変わりました":"確認の条件が変わりました。操作を取り消しました";publish();return;
        }
        if(!preparation.begun())return;
        try{
            if(!preparation.poll())return;
            var ticket=preparationTicket;int side=invitationSide;boolean individual=individualRemoval,stage=stageTwo;
            cancelPreparation();
            if(invitation)displayPreparedInvitation(ticket,side);
            else if(stage)finishStageTwo();
            else message=individual?"管理者から外しました":"対応のない管理者をすべて外しました";
            publish();
        }catch(RuntimeException failure){
            // 一覧を保存したあとで止まったときは、取り消したとは書かない（04 §8.1）。
            // When it stopped after the list was saved, do not say it was cancelled (04 §8.1).
            boolean committed=committedNotApplied;
            cancelPreparation();message=committed?"管理者の一覧は保存しました。続きを完了できないため、通信を止めました"
                    :invitation?"招待を止めました。形式の切り替えを確かめてください":"操作を取り消しました。切り替えを完了できません";publish();
        }
    }
    /**
     * OFFER_WAIT の期限が切れたか。期限は核の {@link GroupAdministration#PENDING_NANOS}（仮の値）。時計が戻ったときも切れたとみなす。
     * <p>
     * Whether the OFFER_WAIT deadline has passed. The deadline is the core {@link GroupAdministration#PENDING_NANOS} (a provisional value). A clock that went back also counts as expired.
     *
     * @param began OFFER を送る直前の単調時計の値。Monotonic clock value just before sending OFFER.
     * @param now 今の単調時計の値。The current monotonic clock value.
     * @return 切れたら true。True if expired.
     */
    static boolean offerExpired(long began,long now){return now<began||now-began>=GroupAdministration.PENDING_NANOS;}
    private void cancelPreparation(){
        managementPending=null;removalBasis=null;
        individualRemoval=false;stageTwo=false;
        if(preparation!=null){preparation.close();preparation=null;}
        confirmation=null;managementBusy=false;preparationTicket=null;Crypto.wipe(preparationBasis);preparationBasis=null;
        main.accept(ui::hideManagementConfirmation);
    }
    private void stopCommittedPreparation(){
        committedNotApplied=true;storageStopped=true;reconnect.stop();stopNetwork();
    }
    private void clearAdministration(){
        if(incomingAdministration!=null){incomingAdministration.close();incomingAdministration=null;}
        administrationRequests.clear();outboundAdministration=null;
    }
    private void sendAdministration(byte[] peer,byte[] session,AdminControl value){
        byte[] wire=value.envelope();
        try{if(!endpoint.sendIfSession(peer,session,wire,CorePersistenceCoordinator.Operation.ADMINISTRATION))throw new IllegalStateException("相手に送れません");}
        finally{Crypto.wipe(wire);}
    }
    private void receiveAdministration(byte[] peer,byte[] session,byte[] wire){
        try{
            var value=AdminControl.fromEnvelope(wire);var service=incoming();
            var reply=service.receive(managedSessions,peer,session,value);
            if(reply!=null){outboundAdministration=reply;sendAdministration(peer,session,reply);}
            if(value.operation()==AdminControl.Operation.REQUEST||value.operation()==AdminControl.Operation.KEY_PROOF){
                var certificate=managedSessions.peerCertificate(peer);if(certificate==null)return;
                administrationRequests.put(memberName(peer),new AdministrationRequest(value,session,certificate));
                var pending=managementPending;
                if(pending!=null&&pending.step==ManagementStep.OFFER_WAIT&&managementCurrent(pending)
                        &&Crypto.equal(peer,Crypto.blake2s(pending.target.field(0)))){
                    approveAdministration(peer);cancelPreparation();
                }
            }
        }catch(Exception rejected){reject++;}
    }
    private void approveAdministration(byte[] peer)throws Exception{
        var request=administrationRequests.get(memberName(peer));
        if(request==null||!Arrays.equals(request.session,managedSessions.sessionId(peer))
                ||!Arrays.equals(request.certificate,managedSessions.peerCertificate(peer).encode()))throw new IllegalStateException("依頼の条件が変わりました");
        var service=incoming();var candidate=service.approve(managedSessions,peer);boolean[] saved={false};long before=group.saveSeq;
        try{
            synchronized(managedSessions){saving(()->{
                service.persist(candidate,snapshot->{store.persistenceHooks(group).save(snapshot);saved[0]=true;},value->{});return null;
            });}
        }catch(Exception failure){if(saved[0]||group.saveSeq>before)stopCommittedPreparation();throw failure;}
        administrationRequests.remove(memberName(peer));
        try{sendAdministration(peer,request.session,candidate.notice());}
        catch(RuntimeException failure){stopCommittedPreparation();throw failure;}
        message="管理者の権限を付けました";
    }
    private boolean saveGrantedAdministration(AdminRecords.Record list){
        var proof=outboundAdministration;if(proof==null||incomingAdministration==null||group.isAdministrator())return false;
        var binding=list.binding(proof.administratorKey());
        if(binding==null||binding.state()!=AdminBinding.State.BOUND||!Crypto.equal(binding.memberId(),group.id())
                ||!Arrays.equals(binding.possessionProof(),proof.encode()))return false;
        var service=incomingAdministration;boolean[] saved={false};byte[][] activation={null};long before=group.saveSeq;
        try{
            synchronized(managedSessions){saving(()->{
                var candidate=service.received(list,group.state.revocations());
                service.persist(candidate,(snapshot,secret)->{
                    if(secret.length!=32)throw new IllegalStateException("付与の根拠を確かめられません");
                    activation[0]=secret.clone();
                    try{store.saveMembership(group,snapshot,secret);saved[0]=true;}
                    catch(Exception failure){throw new IllegalStateException("付与を保存できません");}
                },value->{});return null;
            });}
            if(!service.isAdministrator())throw new IllegalStateException("付与を適用できません");
            Crypto.wipe(group.administratorSecret);group.administratorSecret=activation[0];activation[0]=null;
            outboundAdministration=null;refreshManagement=true;message="管理者の権限を保存しました";return true;
        }catch(Exception failure){
            if(saved[0]||group.saveSeq>before){committedNotApplied=true;storageStopped=true;reconnect.stop();throw new IllegalStateException("付与を完了できません");}
            // 保存前の失敗（保留の所持証明の期限切れなど）は付与を取り消し、保持役を止めない。
            // 一覧は管理DHTの保留に残り、次の再試行で一般メンバーとして受ける（DTAK-22）。
            // A pre-save failure (such as an expired pending possession proof) cancels the grant without stopping the holder.
            // The list stays pending in the management DHT and is received as an ordinary member on the next retry (DTAK-22).
            // 取り消したことを本人の画面に固定文で知らせる。直接の受信と再試行の両方がここを通る（DTAK-31）。
            // Tell the member about the cancellation with fixed text; both direct receipt and retry pass here (DTAK-31).
            clearAdministration();message=GRANT_CANCELLED;
            throw new ManagedDhtStore.PersistenceDeferred();
        }finally{Crypto.wipe(activation[0]);}
    }
    private void receivePreparationMessage(byte[] peer,byte[] session,RenewalMessage message)throws Exception {
        if(message.operation()==RenewalMessage.Operation.PROOF_REPLY){
            if(preparation!=null&&preparationCurrent())preparation.reply(peer,session,message);
            return;
        }
        if(incomingAdministration!=null&&!Arrays.equals(incomingAdministration.certificate().encode(),group.certificate.encode())){
            incomingAdministration.close();incomingAdministration=null;
        }
        if(incomingAdministration==null)incomingAdministration=administration();
        if(message.operation()==RenewalMessage.Operation.PROOF_REQUEST){
            var reply=incomingAdministration.receiveProofRequest(managedSessions,peer,session,message);
            if(!renewalCandidate(()->proofRequests.remember(peer,session,message)))return;
            endpoint.sendIfSession(peer,session,reply.encode(),CorePersistenceCoordinator.Operation.RENEWAL);
        }else{
            var certificate=incomingAdministration.receiveCertificateDelivery(managedSessions,peer,session,message,next->{
                try{saving(()->store.saveLocalRenewal(group,next));}
                catch(Exception failure){throw new IllegalStateException("証明書を保存できません");}
            });
            proofRequests.forget(peer);endpoint.updateLocalCertificate(certificate);endpoint.startIfPermitted(peer,CorePersistenceCoordinator.Operation.RECONNECT);
        }
    }
    private boolean recoveryCannotContinue(){
        long now=runtime.nanos.getAsLong();
        return now<recoveryBegan||now-recoveryBegan>=240_000_000_000L||recovery!=null&&recovery.exhausted();
    }
    private String managementStopText(){
        if(invalidStopMarker||group!=null&&group.invalidStopMarker)return "保存した停止の記録を確かめられません。通信を止めています";
        if(committedNotApplied||persistence!=null&&persistence.stopReason()==CorePersistenceCoordinator.StopReason.COMMITTED_NOT_APPLIED)
            return "保存した変更を適用できません。通信を止めています";
        if(recoveryUnavailable)return RECOVERY_UNAVAILABLE;
        if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.PERSISTING)
            return recoveringNetwork?"保存がいっぱい。通信を止め、取り消しの一覧を保存しています":"保存中です。通信と操作を一時的に止めています";
        if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.RECOVERING_REVOCATIONS){
            if(recoveryCannotContinue())return RECOVERY_UNAVAILABLE;
            return "保存がいっぱい。通信を止め、取り消しの一覧を取り直しています";
        }
        if(storageStopped||group!=null&&group.storageBlocked||persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED)
            return "保存がいっぱい。通信を止めています";
        return "";
    }
    private void register(Invitation value,long epoch) {
        // provider は核の join スレッドで動く。告知を保存してから、公開記録と秘密の写しを固定する。
        // The provider runs on the core join thread. Persist the announcement before fixing public records and secret copies.
        byte[] expected=group.peerCertificate==null?null:group.peerCertificate.field(0);
        try(var administration=new GroupAdministration(group.state,group.certificate,group.identitySecret,group.handshakeSecret,
                group.administratorSecret,clock,runtime.nanos,random);
            var materials=administration.invitationMaterials(group.groupKey,group.keyVersion,expected)){
            Objects.requireNonNull(materials);
        }
        var materialState=LanGroup.restore(group.groupId,group.urlAdmin,group.state.snapshot(),clock);
        // 起点の添えた署名は、保存した最初の版のものを使い回さず、今の一覧に今の管理者の鍵で添え直す（04 §4.4、答え 109）。
        // Do not reuse the saved anchor signature of the first version; re-sign the current list with the current administrator key (04 §4.4, answer 109).
        var anchor=materialState.administrators();
        var issuer=new JoinHandshake.Admin(value,anchor,AdminRecords.signAnchor(anchor,group.administratorSecret),clock,runtime.nanos);
        byte[] handshake=group.handshakeSecret.clone(),admin=group.administratorSecret.clone(),psk=group.groupKey.clone();
        var chain=List.of(materialState.administrators());long version=group.keyVersion;
        try {
            invitation=endpoint.registerInvitation(issuer,()->new UdpEndpoint.JoinMaterials(handshake.clone(),admin.clone(),
                    (expected==null?JoinHandshake.Materials.verified(materialState,chain,version,psk):JoinHandshake.Materials.verified(materialState,chain,version,psk,expected))),joined->enqueue(()->{
                if(epoch!=generation.get()||group==null||!permits(CorePersistenceCoordinator.Operation.INVITATION))return;
                try{
                    group.state.verifyCertificate(joined.certificate(),joined.handshakeKey());
                    if(expected!=null){
                        // 入り直しの返事だけでは、相手の保存した証明書を進めない。
                        // Do not advance the peer's saved certificate on the rejoin reply alone.
                        // 案 (1)（04 §4.4）: その場で発行した証明書の鍵と求めの送り元へ、管理者から握手を始める予定を組む。
                        // Option (1) (04 §4.4): plan an administrator-started handshake to the key of the certificate just issued and to the request's source.
                        planRejoinStart(RejoinStart.issued(expected,joined.identityKey(),joined.handshakeKey(),joined.address(),runtime.nanos.getAsLong()));
                        message="相手の加入を認めました。接続するを押してください";
                        log("LAN_MEMBER_ISSUED");main.accept(()->{if(!stopped)ui.hideSensitive();});publish();return;
                    }
                    savePeer(joined.certificate(),joined.address());
                    endpoint.rememberPeer(group.peerCertificate);peerInCore=true;endpoint.setPeerAddress(Crypto.blake2s(group.peerCertificate.field(0)),group.peerAddress);
                    message="相手の加入を認めました。接続するを押してください";log("LAN_MEMBER_ISSUED");
                    main.accept(()->{if(!stopped)ui.hideSensitive();});publish();
                }catch(Exception e){fail("相手の記録を保存できません。通信を停止しました");}
            }));
            // 登録のcloseより前に秘密を消さない。stopNetworkで核を閉じたあとに片付ける。
            invitationSecrets=new byte[][]{handshake,admin,psk};
        }catch(RuntimeException e){issuer.close();Crypto.wipe(handshake);Crypto.wipe(admin);Crypto.wipe(psk);throw e;}
    }
    private static final class JoinOperation implements AutoCloseable {
        final byte[] identity,handshake;final long epoch;
        LanGroup previous;ReconnectSupervisor priorReconnect;
        final AtomicReference<LanGroup> candidate=new AtomicReference<>();
        final AtomicReference<LanRuntime.Pending> staged=new AtomicReference<>();
        volatile boolean fatal;
        // 仮の保存で版 5 の停止印の破損に気づいたら立てる。失敗のあとに前のグループへ写す（DTAK-20。04 §4.5）。
        // Set when staging finds a broken version 5 stop marker; copied to the previous group after the failure (DTAK-20, 04 §4.5).
        volatile boolean invalidStopMarker;
        volatile SessionManager sessions;
        Future<AdminRecords.Record> future;
        JoinOperation(byte[] identity,byte[] handshake,long epoch){this.identity=identity.clone();this.handshake=handshake.clone();this.epoch=epoch;}
        public void close(){Crypto.wipe(identity);Crypto.wipe(handshake);LanGroup value=candidate.getAndSet(null);if(value!=null)value.close();}
    }
    private JoinOperation joiningOperation;
    private byte[][] invitationSecrets;
    void join(Invitation value,Ticket ticket){submit(()->{
        try(value) {
            requireReady();requireTicket(ticket);LanRuntime.Link selected=requireWifi();requireGroup();
            boolean rejoin=savedMember&&(certificateExpired||keyMissed);
            if(!StoreRecovery.canJoin(group!=null||savedMember)&&!rejoin)throw new Unavailable("所属済みです");
            if(rejoin&&!group.state.administrators().hasEntry(value.adminPublicKey()))throw new Unavailable("加入できませんでした。管理者側の状態も確認してください。管理者が招待を出せる場合は、新しい招待でやり直してください");
            LanGroup previous=rejoin?group:null;ReconnectSupervisor prior=reconnect.snapshot();
            byte[] identity=rejoin?group.identitySecret.clone():LanGroup.random(random),handshake=LanGroup.random(random);
            byte[] administrator=value.adminPublicKey(),remoteKey=value.handshakePublicKey();
            InetSocketAddress address=new InetSocketAddress(InetAddress.getByAddress(value.adminAddress()),value.udpPort());
            UdpEndpoint.DatagramIo socket=null;JoinHandshake.Joiner joiner=null;boolean socketOwned=false;
            try {
                // 未所有の口と鍵を片付けてから、前のグループで開き直す。
                try{
                    reconnect.stop();stopNetwork();long epoch=generation.incrementAndGet();
                    try{socket=selected.open(store.port());}catch(java.io.IOException e){throw new Unavailable("加入の口を開けません。ポートを確かめてください");}joiner=rejoin?JoinHandshake.Joiner.rejoin(value,identity,handshake,clock,previous.state,previous.certificate,previous.keyVersion,
                            previous.groupKey,previous.state.announcement(),previous.state.revokedSubjects()):new JoinHandshake.Joiner(value,identity,handshake,clock);
                    UdpEndpoint next=new UdpEndpoint(socket,receiver(epoch),runtime.nanos,reason->closed(epoch,reason));
                    opened(next,selected);socketOwned=true;next.pinPeerAddress(remoteKey,address);joining=true;joinBegan=runtime.millis();
                    JoinOperation operation=new JoinOperation(identity,handshake,epoch);operation.previous=previous;operation.priorReconnect=prior;
                    joiningOperation=operation;
                    operation.future=next.join(value,joiner,joined->{
                        LanGroup candidate=null;SessionManager manager=null;
                        try {
                            if(stopped||epoch!=generation.get())throw new Abandoned();
                            candidate=rejoin?LanGroup.rejoined(previous,operation.handshake,administrator,joined,clock):LanGroup.joined(store.port(),operation.identity,operation.handshake,administrator,joined,clock);
                            if(!rejoin)candidate.pendingPeer(remoteKey,address);
                            operation.staged.set(store.stage(candidate));
                            if(stopped||epoch!=generation.get())throw new Abandoned();
                            // 引き継ぐ時刻は渡さない。加入の握手の鍵は新しく、相手の時刻の記録（鍵ごと）にまだ載っていないため（DTAK-35）。
                            // No carried-over timestamp is passed. The join handshake key is new and not yet in the peer's timestamp record (per key) (DTAK-35).
                            manager=new SessionManager(joined.state(),joined.certificate(),operation.handshake,candidate.groupKey,candidate.keyVersion,clock,runtime.nanos,LanGroup.coreGroupSize());
                            operation.candidate.set(candidate);candidate=null;SessionManager result=manager;operation.sessions=result;manager=null;return result;
                        }catch(Exception e){
                            if(candidate!=null&&candidate.invalidStopMarker)operation.invalidStopMarker=true;
                            if(!(e instanceof Abandoned)&&!rejoin)operation.fatal=true;throw new IllegalStateException("加入結果を保存できません");
                        }
                        finally{if(candidate!=null)candidate.close();if(manager!=null)manager.close();}
                    });
                    joiner=null;
                    message="加入中";log("LAN_JOIN_STARTED");
                }finally{Crypto.wipe(identity);Crypto.wipe(handshake);if(joiner!=null)joiner.close();if(!socketOwned&&socket!=null)socket.close();}
            }catch(Exception e){
                if(!rejoin)throw e;
                restoreFailedJoin(previous,prior,e instanceof AdminState.ClockFailure);
            }
        }
    },value::close);}
    /** 「DHTを探し直す」ボタン。作業の列で押しを処理し、結果は状態テキストの固定文で見せる。 */
    void rescanDht(){enqueue(()->{if(dht!=null)dht.press();publish();});}
    private void startDht(UdpEndpoint next,SessionManager managed,LanRuntime.Link selected,long epoch){
        stopDht();
        try{
            LanRuntime.Link link=selected;int prefix=link.prefixLength();
            byte[] ipv4=link.address().getAddress();
            LanDht.Config cfg=new LanDht.Config();
            cfg.groupId=group.groupId.clone();cfg.self=new DhtId(group.id());cfg.ipv4=ipv4;cfg.prefix=prefix;
            cfg.coordinator=persistence;
            cfg.wire=new LanDht.EndpointWire(next,managed);cfg.nanos=runtime.nanos;cfg.wall=clock;cfg.jitter=runtime.dhtJitter;
            LanGroup owner=group;int port=store.port();
            cfg.reserve=()->{
                if(!permits(CorePersistenceCoordinator.Operation.DHT_WRITE))throw new IllegalStateException("Discovery publication is suspended");
                return saving(()->store.reserveDhtVersion(owner));
            };
            cfg.issuer=(version,signedAt)->{
                DiscoveryRecord[] record={null};coordinated(CorePersistenceCoordinator.Operation.DHT_WRITE,
                    ()->record[0]=DiscoveryRecord.issue(owner.groupId,owner.identitySecret,Crypto.x25519Public(owner.handshakeSecret),ipv4,port,version,signedAt));
                return record[0];
            };
            cfg.rejoining=()->joiningOperation!=null;
            cfg.pinWaiting=()->owner.peerCertificate==null&&owner.pendingHandshake!=null;
            cfg.revoked=id->owner.state.revocations().hasEntry(id.bytes());
            cfg.storedPeer=()->owner.peerCertificate==null?null:Crypto.blake2s(owner.peerCertificate.field(0));
            cfg.storedContact=id->{
                if(owner.peerCertificate==null||owner.peerAddress==null)return null;
                byte[] stored=Crypto.blake2s(owner.peerCertificate.field(0));
                try{
                    if(!Arrays.equals(stored,id.bytes()))return null;
                    return new DhtWire.NodeContact(id,owner.peerCertificate.field(1),owner.peerAddress.getAddress().getAddress(),owner.peerAddress.getPort());
                }finally{Crypto.wipe(stored);}
            };
            cfg.log=this::log;
            if(persistence!=null)cfg.management=new ManagedDhtExchange(owner,managed,persistence,managementUnion,clock,managementClock,runtime.nanos,random,store);
            if(cfg.management!=null)cfg.management.transport(recovery);
            if(cfg.management!=null){
                cfg.management.beforeAdministrators(this::saveGrantedAdministration);
                cfg.management.administratorRemoved(()->{clearAdministration();cancelPreparation();forgetRestored();});
                // 段階 2 を待つ鍵が今の状態に合うとき（段階 2 を始められるとき）だけ、段階 1 の記録を出す。
                // Publish the stage-1 records only while the pending key fits the state (while stage 2 can be started).
                byte[] pending=owner.restored.key();
                var records=pending!=null&&Arrays.equals(pending,stageTwoKey())?restoredRecords(owner):List.<io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord>of();
                if(!records.isEmpty())cfg.management.restored(records);
            }
            final LanDht created;
            try{created=new LanDht(cfg);}catch(RuntimeException|LinkageError failure){if(cfg.management!=null)cfg.management.close();throw failure;}
            dht=created;
            next.allowDiscoveredReplies(created::allowsReply);
            next.onVolatilePeerForgotten(peer->enqueue(()->{if(epoch==generation.get()&&dht==created)created.peerForgotten(peer);}));
        }catch(RuntimeException|LinkageError e){
            // DHT だけ止める。端点や CoT の同期は止めない。例外の文面は記録しない。
            dht=null;log("DHT_START_FAILED");
        }
    }
    private void stopDht(){
        LanDht current=dht;dht=null;
        if(current!=null)current.close();
    }
    void sendTest(){submit(()->{
        requireReady();if(endpoint==null||group==null||group.peerCertificate==null){message="相手と接続してください";return;}
        byte[] peer=Crypto.blake2s(group.peerCertificate.field(0)),plain=LanSupport.testData();
        try{if(endpoint.send(peer,plain)){tx++;message="試験DATAを送信しました";log("LAN_TEST_TX count="+tx);}else message="送信できません。セッションの確立を待ってください";}
        finally{Crypto.wipe(plain);}
    });}
    void setPort(int port){submit(()->{requireReady();if(port<49152||port>65535)throw new Unavailable("49152〜65535の番号を入れてください");if(endpoint!=null)throw new Unavailable("通信中です");if(store.portTaken(port))throw new Unavailable(PORT_TAKEN);requireGroup();store.setPort(port,group);releaseGroup();message="ポートを保存しました";});}
    void disconnect(){submit(()->{reconnect.stop();stopNetwork();releaseGroup();message="通信を停止しました";main.accept(()->{if(!stopped)ui.hideSensitive();});});}
    /**
     * このグループへ自分の位置を送るかを選び、枠の position.bin に保存してからハブへ伝える（AC#5。04 §8.4・9 章の 43）。
     * 選べるのは、グループに入っているときだけ（未所属の選択は消去や作成の失敗で消えるため）。保存に失敗したら、前の選択のまま固定文を出す。
     * <p>
     * Chooses whether the own position is sent to this group, saves it in the slot's position.bin, then tells the hub (AC#5; 04 §8.4, chapter 9 item 43).
     * It can be chosen only while in a group (a choice made without a group would be lost by erasing or a failed creation). If saving fails, the previous choice stays and a fixed text is shown.
     * @param send 送るなら true。True to send.
     */
    void sendPosition(boolean send){submit(()->{
        if(store==null||!savedMember)throw new Unavailable(POSITION_UNAVAILABLE);
        try{store.savePosition(send);}catch(Exception|LinkageError e){throw new Unavailable(POSITION_SAVE_FAILED);}
        position=send?PositionChoice.Reading.SEND:PositionChoice.Reading.QUIET;runtime.cot.sendPosition(send);
        message=send?POSITION_ON:POSITION_OFF;
    });}
    // 保存から位置の選択を読み直してハブへ伝える。読めないときは送らない（安全側）。投げない。
    // Rereads the position choice from storage and tells the hub. When unreadable it does not send (the safe side). Never throws.
    private void applyPosition(){
        PositionChoice.Reading next;
        try{next=store==null?PositionChoice.Reading.UNREADABLE:store.loadPosition();}
        catch(RuntimeException|LinkageError e){next=PositionChoice.Reading.UNREADABLE;}
        position=next;
        try{runtime.cot.sendPosition(next.sends());}catch(RuntimeException e){log("LAN_POSITION_FAILED");}
    }
    // 自分の証明書が無効なときの消去。1 つ目は今のとおり消去する。2 つ目からの枠は自分では消せない（GroupStores が断る）ので、帯の消去で外すよう知らせる（04 §8.4）。
    // Erasing when the own certificate is invalid. The first group erases as today. A second or later slot cannot erase itself (GroupStores refuses), so the user is told to remove it with the strip's erase (04 §8.4).
    private void eraseInvalidCertificate()throws Exception {
        try{eraseInternal();message="自分の証明書が無効です。消去しました";}
        catch(GroupStores.SlotEraseRefused e){ready=false;message=SLOT_CERTIFICATE_INVALID;}
    }
    void erase(){submit(this::eraseInternal);}
    private void eraseInternal()throws Exception {
        reconnect.stop();
        generation.incrementAndGet();
        // 消去が途中で失敗しても、段階 2 の待ちの時間の印を戻し、グループを手放す（戻した鍵の覚えはグループと一緒に手放す）。
        // 位置の選択は消去で消えるので、保存から読み直してハブへ伝える（9 章の 43）。
        // Even if erasing fails midway, reset the stage-2 wait-time mark and release the group (the restored-key memory is released with the group).
        // Erasing deletes the position choice, so it is reread from storage and passed to the hub (chapter 9 item 43).
        try{store=runtime.stores.erase(this::stopNetwork,this::releaseGroup);}
        finally{forgetRestored();stopNetwork();releaseGroup();applyPosition();carriedTimestamp=null;}
        if(wifi==null)wifi=runtime.network.open(()->enqueue(this::networkChanged));
        savedMember=false;savedAdmin=false;administrator=false;publicGroup="";certificateExpired=keyMissed=revokedPeerForgotten=false;storageWarning="";syncUidLimitReached=false;externalLimitReached=false;loadedExternal=null;
        ready=selfCheckPassed;storageStopped=false;invalidStopMarker=false;committedNotApplied=false;recoveryUnavailable=false;joining=false;tx=rx=reject=0;message="消去しました。グループを作るか、新しい招待を読んでください";
        main.accept(()->{if(!stopped)ui.hideSensitive();});log("LAN_ERASED");
    }
    private void networkChanged(){
        if(stopped)return;var snapshot=networkSnapshot();LanRuntime.Link current=snapshot.link;
        if(observedRevision!=snapshot.revision||!same(observed,current)) {
            reconnect.stop();observed=current;observedRevision=snapshot.revision;networkGeneration.incrementAndGet();
            long began=runtime.millis();generation.incrementAndGet();stopNetwork();releaseGroup();
            message="Wi-Fiが変わりました。戻ったら接続するを押してください";
            main.accept(()->{if(!stopped)ui.hideSensitive();});log("LAN_WIFI_STOP elapsedMs="+(runtime.millis()-began));
        }publish();
    }
    private void poll()throws Exception {
        retryRelease();
        networkChanged();
        if(inbox.size()!=0&&(persistence==null||persistence.state()!=CorePersistenceCoordinator.State.PERSISTING))scheduleDrain();
        if(endpoint==null&&!releasePending&&ready&&savedMember&&selection()!=null&&!certificateExpired&&reconnect.due(runtime.nanos.getAsLong())){
            try{
                requireGroup();
                // 口が閉じている間に自分の証明書が切れたメンバーは、手の「接続する」と同じに、口を開けずに期限切れの文を出して入り直しを待つ
                // （04 §4.4。DTAK-36）。核は期限切れの自分の証明書で口を開けないので、開けようとすると失敗を 3 回数えて止まるだけになる。
                // A member whose own certificate expired while the endpoint was closed does not open it, shows the expiry text, and waits
                // for a rejoin, the same as with the manual Connect (04 §4.4; DTAK-36). The core does not open an endpoint with an expired
                // own certificate, so trying to open it would only count three failures and stop.
                if(group!=null&&!group.isAdministrator()&&group.localCertificateReason()==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_EXPIRED){
                    reconnect.stop();certificateExpired=true;message=EXPIRED;releaseGroup();
                }else{openMember();startPeer();}
            }
            catch(StoredCertificateFailure e){
                reconnect.stop();
                if(e.reason==UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_INVALID){eraseInvalidCertificate();}
                else{message=e.reason==UdpEndpoint.CloseReason.CLOCK_FAILURE?CLOCK:INTERNAL;releaseGroup();}
            }
            catch(Exception e){reconnect.failed(runtime.nanos.getAsLong());if(!reconnect.active())message=RETRY_STOPPED;}
        }
        if(joiningOperation!=null&&joiningOperation.future!=null&&joiningOperation.future.isDone()) {
            JoinOperation operation=joiningOperation;
            try{operation.future.get();}
            catch(ExecutionException|CancellationException e){failedJoin();publish();return;}
            if(stopped||operation.epoch!=generation.get()){failedJoin();publish();return;}
            LanGroup candidate=operation.candidate.getAndSet(null);
            if(candidate==null)throw new IllegalStateException("加入の結果がありません");
            try{
                if(operation.previous!=null)store.acceptRejoined(operation.future,operation.previous,candidate,operation.staged.get());
                else store.acceptJoined(operation.future,operation.staged.get());
                operation.staged.set(null);
            }catch(Exception e){candidate.close();if(operation.previous!=null){failedJoin();publish();return;}throw e;}
            boolean rejoined=operation.previous!=null;
            joiningOperation=null;operation.close();if(rejoined&&group!=null)group.close();group=candidate;joining=false;
            // 加入・入り直しは新しい握手の鍵を使い、相手の時刻の記録は鍵ごとに別なので、前の時刻を引き継がない（DTAK-35）。
            // A join or rejoin uses a new handshake key and the peer's timestamp record is per key, so the previous timestamp is not carried over (DTAK-35).
            carriedTimestamp=null;
            certificateExpired=keyMissed=false;reconnect.enable(rejoined?runtime.nanos.getAsLong():Long.MAX_VALUE);
            if(rejoined){
                try{openMember();startPeer();message="握手中";}
                catch(Unavailable e){reconnect.stop();releaseGroup();message=e.getMessage();}
            }else{
                // 保存した所属から共通の調整層を作り、加入用の口の世代を終える。
                // Build shared coordination from the saved membership and end the join endpoint's generation.
                try{openMember();message="加入が完了しました。管理者からの接続を待っています";}
                catch(Unavailable e){reconnect.stop();releaseGroup();message=e.getMessage();}
            }
            log("LAN_JOINED elapsedMs="+(runtime.millis()-joinBegan));
        }
        if(endpoint!=null&&group!=null&&!joining) {
            if(recovery!=null){
                var candidates=new ArrayList<byte[]>();
                if(group.peerCertificate!=null)candidates.add(Crypto.blake2s(group.peerCertificate.field(0)));
                for(var known:endpoint.knownPeers()){
                    byte[] id=Crypto.blake2s(known.certificate().field(0));
                    if(candidates.stream().noneMatch(value->Arrays.equals(value,id)))candidates.add(id);
                }
                if(roster!=null&&persistence.permits(CorePersistenceCoordinator.Operation.ROSTER)){
                    for(var candidate:candidates)roster.registerFirst(candidate);
                    if(persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED){
                        storageStopped=true;reconnect.stop();message="保存がいっぱい";stopNetwork();publish();return;
                    }
                    roster.poll(candidates);
                }
                recovery.poll(candidates);finishRecovery();
                if(endpoint==null)return;
            }
            if(persistence!=null&&!persistence.permits(CorePersistenceCoordinator.Operation.CATCH_UP)){
                pollPreparation();
                message="保存がいっぱい";publish();return;
            }
            var peers=endpoint.knownPeers();
            if(sync!=null&&permits(CorePersistenceCoordinator.Operation.CATCH_UP))for(var peer:peers){
                byte[] id=Crypto.blake2s(peer.certificate().field(0)),session=endpoint.sessionId(id);
                try{if(permits(CorePersistenceCoordinator.Operation.CATCH_UP)){if(session==null)sync.disconnected(id);else sync.connected(id,session);}}
                finally{Crypto.wipe(id);Crypto.wipe(session);}
            }
            // 署名者が外れた保存の相手を、出し直しの証明書（更新待ちか名簿）へ差し替えて保存したら、口の期待もその証明書へ替える（04 §4.5）。
            // 替えるのに失敗したら記録だけにし、やり直さない（保存の相手は差し替えた証明書なので、口を開き直すとき、その証明書から期待を入れ直す）。
            // When the saved peer whose signer left was replaced with its reissued certificate (pending renewal or roster), the endpoint's expectation is switched to that certificate too (04 §4.5).
            // If switching fails, it is only logged and not retried (the saved peer is the replacement certificate, so the expectation is set again from it when the endpoint is reopened).
            if(group.signerRemovedPeerReplaced&&group.peerCertificate!=null&&endpoint!=null){
                group.signerRemovedPeerReplaced=false;
                try{endpoint.expectPeerCertificate(group.peerCertificate);log("LAN_SIGNER_REMOVED_PEER_REPLACED");}
                catch(RuntimeException failure){log("LAN_SIGNER_REMOVED_PEER_REPLACE_FAILED");}
            }
            // 署名者が外れて保存の相手を捨てたら、その相手とのセッションは確立していない扱いにする（04 §4.5）。
            // 同じ身元が有効な新しい証明書で残っていれば、下で保存し直す前に記録するため、相手を保存し直す処理より先に見る。
            // When the saved peer was dropped because its signer left, treat the session with it as not established (04 §4.5).
            // This is checked before the peer is saved again below, so that the drop is logged even when the same identity remains with a valid new certificate.
            if(group.peerCertificate==null&&group.signerRemovedPeerForgotten&&peerInCore){established=false;peerInCore=false;log("LAN_SIGNER_REMOVED_PEER");}
            if(!peers.isEmpty()) {
                var peer=peers.get(0);
                byte[] id=Crypto.blake2s(peer.certificate().field(0)),pending=group.pendingRenewal(id);
                try {
                    var first=endpoint.authenticatedFirstCertificate(id);
                    boolean maySave=pending==null||first!=null&&java.util.Arrays.equals(first.encode(),peer.certificate().encode());
                    if(maySave&&(group.peerCertificate==null||peer.certificate().issuedAt()>group.peerCertificate.issuedAt())){savePeer(peer.certificate(),peer.address());peerInCore=true;} // 核が知る相手なので表にいる / The core knows it, so it is in the table
                    else if(pending!=null&&pending[0]==10&&AdminRecords.decode(pending).format()==1&&first!=null
                            &&java.util.Arrays.equals(first.encode(),group.peerCertificate.encode())) {
                        byte[] previous=group.removeRenewal(id);
                        try{saving(()->{store.save(group);return null;});group.retainPeerCertificatePermission();Crypto.wipe(previous);}
                        catch(Exception failure){group.restoreRenewal(id,previous);throw failure;}
                    }
                }finally{Crypto.wipe(id);Crypto.wipe(pending);}
            }
            if(group.peerCertificate!=null&&group.state.revocations().hasEntry(Crypto.blake2s(group.peerCertificate.field(0)))){
                endpoint.forgetPeer(Crypto.blake2s(group.peerCertificate.field(0)));group.forgetRevokedPeer();
                try{saving(()->{store.save(group);return null;});}catch(Exception e){log("LAN_REVOKED_PEER_SAVE_FAILED");}
                message="相手は失効しました";
            }
            keyMissed|=endpoint.sawNewerKeyVersion();if(preparation==null||!preparation.begun())renewPeer();showMemberFirst();
            pollRejoinStart();
            if(group.peerCertificate!=null) {
                boolean current=endpoint.isEstablished(Crypto.blake2s(group.peerCertificate.field(0)));
                if(current&&!established){
                    long epoch=generation.get();main.accept(()->{if(!stopped&&epoch==generation.get())runtime.cot.reconnected();});
                    message="セッションが確立しました";log("LAN_ESTABLISHED elapsedMs="+(connectBegan==0?0:runtime.millis()-connectBegan));
                }
                if(current){reconnect.established();keyMissed=false;peerInCore=true;}
                else if(established)reconnect.retry(runtime.nanos.getAsLong());
                if(!current&&reconnect.due(runtime.nanos.getAsLong()))startPeer();
                established=current;
            }
        }
        if(dht!=null)dht.step();
        pollPeerContact();
        if(refreshManagement){refreshManagement=false;if(dht!=null){dht.close();dht=null;}startDht(endpoint,managedSessions,bound,generation.get());}
        if(committedNotApplied){stopNetwork();publish();return;}
        // OFFER_WAIT は核の所持証明の保留と同じ期限で取り消す。再送・取消用の通信はしない（04 §4.5）。
        // Cancel OFFER_WAIT at the same deadline as the core possession-proof hold; no resend and no cancel message (04 §4.5).
        if(managementPending!=null&&managementPending.step==ManagementStep.OFFER_WAIT
                &&offerExpired(managementPending.offerBegan,runtime.nanos.getAsLong())){cancelPreparation();message=OFFER_EXPIRED;}
        // 確認の条件が変わったら取り消す。OFFER_WAIT のときは期限切れと同じ固定文を出す。ほかの段階は文を出さない（04 §4.5）。
        // Cancel when the confirmation conditions changed; show the same fixed text as the deadline for OFFER_WAIT, and no text for other steps (04 §4.5).
        if(managementPending!=null&&!managementCurrent(managementPending)){
            boolean offerWait=managementPending.step==ManagementStep.OFFER_WAIT;
            cancelPreparation();if(offerWait)message=OFFER_EXPIRED;
        }
        pollNaming();
        pollPreparation();
        closeRemovalWindow();
        if(persistence!=null&&persistence.state()==CorePersistenceCoordinator.State.STORAGE_FAILED){
            storageStopped=true;reconnect.stop();message="保存がいっぱい";stopNetwork();
        }
        publish();
    }
    private void savePeer(AdminRecords.Record certificate,InetSocketAddress address)throws Exception {
        saving(()->store.savePeer(group,certificate,address));
        if(endpoint!=null)endpoint.expectPeerCertificate(group.peerCertificate);
    }
    private boolean receiveRenewal(byte[] wire){
        // 旧項目8は消費して捨てる。形式2の更新には専用の入口だけを使う。
        try{return SyncWire.renewalCertificate(wire)!=null;}catch(RuntimeException malformed){return false;}
    }
    private <T> T renewalCandidate(java.util.function.Supplier<T> action){
        if(persistence==null)return action.get();
        Object[] value={null};persistence.execute(CorePersistenceCoordinator.Operation.RENEWAL,()->value[0]=action.get());
        @SuppressWarnings("unchecked") T result=(T)value[0];return result;
    }
    private boolean applyRenewal(AdminRecords.Record certificate) {
        try {
            var validation=endpoint.renewalValidationIfPermitted(certificate);
            if(validation==UdpEndpoint.RenewalValidation.DENIED)return false;
            if(validation==UdpEndpoint.RenewalValidation.UPDATE){
                saving(()->store.saveLocalRenewal(group,certificate));
                return endpoint!=null&&endpoint.updateRenewalIfPermitted(certificate);
            }
            return true;
        }catch(Exception failure){log("LAN_RENEWAL_REJECTED");return false;}
    }
    private static String renewalPeer(byte[] peer){return java.util.Base64.getEncoder().encodeToString(peer);}
    private void receiveProofRenewal(byte[] peer,byte[] session,byte[] wire) {
        if(persistence!=null&&!persistence.permits(CorePersistenceCoordinator.Operation.RENEWAL))return;
        try {
            var message=RenewalMessage.decode(wire);
            if(message.reason()!=RenewalMessage.Reason.AUTO_RENEWAL){
                receivePreparationMessage(peer,session,message);return;
            }
            if(message.operation()==RenewalMessage.Operation.PROOF_REPLY){receiveProofReply(peer,session,message);return;}
            if(group.peerCertificate==null||!Crypto.equal(peer,Crypto.blake2s(group.peerCertificate.field(0)))
                    ||!Crypto.equal(message.administrator(),group.urlAdmin)||!group.state.administrators().hasEntry(message.administrator())
                    ||!Crypto.equal(message.memberId(),group.id())||!Crypto.equal(message.group(),group.groupId))
                throw new SecurityException("更新を出した管理者が違います");
            group.state.verifyCertificate(group.peerCertificate,group.peerCertificate.field(1));
            if(message.operation()==RenewalMessage.Operation.CERTIFICATE_DELIVERY
                    &&java.util.Arrays.equals(message.certificate(),group.certificate.encode())) {
                // 最初の FIRST が5秒制限で送れなかった場合も、同じ配送で再試行する。保存と回数は変えない。
                endpoint.startIfPermitted(peer,CorePersistenceCoordinator.Operation.RECONNECT);return;
            }
            if(!message.matchesBase(group.certificate))throw new SecurityException("更新の基準が違います");
            if(message.reason()==RenewalMessage.Reason.INVITATION_PREPARE&&group.certificate.format()!=1)
                throw new SecurityException("招待の更新は形式1だけです");
            if(message.reason()==RenewalMessage.Reason.AUTO_RENEWAL&&!ProofRequests.due(group.certificate,clock.millis()))
                throw new SecurityException("更新の時期ではありません");
            if(message.operation()==RenewalMessage.Operation.PROOF_REQUEST) {
                if(message.reason()==RenewalMessage.Reason.AUTO_RENEWAL&&group.certificate.identityProofFormat()==2)
                    throw new SecurityException("本人証明はすでに形式2です");
                if(!renewalCandidate(()->proofRequests.remember(peer,session,message)))return;
                endpoint.sendIfSession(peer,session,RenewalMessage.reply(message,group.identitySecret).encode(),CorePersistenceCoordinator.Operation.RENEWAL);return;
            }
            if(group.certificate.identityProofFormat()!=2&&proofRequests.match(peer,session,message)==null)
                throw new SecurityException("未要求の証明書です");
            var certificate=AdminRecords.decode(message.certificate());
            if(certificate.format()!=2||certificate.identityProofFormat()!=2||!Crypto.equal(certificate.signer(),message.administrator()))
                throw new SecurityException("更新の形式か署名者が違います");
            if(!applyRenewal(certificate))return;proofRequests.forget(peer);
            // 保存済みの証明書を、管理者へ新しいFIRSTで示す。
            endpoint.startIfPermitted(peer,CorePersistenceCoordinator.Operation.RECONNECT);
        }catch(Exception failure){log("LAN_RENEWAL_REJECTED");}
    }
    private void receiveProofReply(byte[] peer,byte[] session,RenewalMessage reply)throws Exception {
        if(!group.isAdministrator()||group.peerCertificate==null||!Crypto.equal(peer,Crypto.blake2s(group.peerCertificate.field(0))))
            throw new SecurityException("求めた相手が違います");
        var request=renewalCandidate(()->proofRequests.match(peer,session,reply));
        if(request==null||!request.matchesBase(group.peerCertificate)||!Crypto.equal(reply.identity(),group.peerCertificate.field(0))
                ||!SignaturePurpose.verifyIdentity(group.groupId,reply.identity(),reply.handshake(),reply.proof()))
            throw new SecurityException("未完の証明要求と違います");
        byte[] pending=group.pendingRenewal(peer);
        try {
            AdminRecords.Record certificate;
            if(pending!=null) {
                certificate=AdminRecords.decode(LanGroup.renewalCertificate(pending));
                if(certificate.format()!=2||!Crypto.equal(certificate.field(2),reply.proof()))throw new SecurityException("保存した本人証明が違います");
                group.state.verifyCertificate(certificate,group.peerCertificate.field(1));
            }else certificate=renewalCandidate(()->group.state.issueCertificateRenewal(group.peerCertificate,reply.proof(),group.administratorSecret,reply.reason(),reply.managementOperation()));
            publishDelivery(peer,session,RenewalMessage.delivery(request,certificate.encode()));
        }finally{Crypto.wipe(pending);}
    }
    private void publishDelivery(byte[] peer,byte[] session,RenewalMessage delivery)throws Exception {
        byte[] wire=delivery.encode(),pending=delivery.pendingValue();
        try {
            saving(()->store.saveIssuedRenewal(group,peer,pending));
            renewalCandidate(()->{
                byte[] previous=deliverySessions.put(renewalPeer(peer),session.clone());Crypto.wipe(previous);
                return null;
            });
            if(endpoint!=null)endpoint.sendIfSession(peer,session,wire,CorePersistenceCoordinator.Operation.RENEWAL);
        }finally{Crypto.wipe(wire);Crypto.wipe(pending);}
    }
    private void renewPeer() {
        if(persistence!=null&&!persistence.permits(CorePersistenceCoordinator.Operation.RENEWAL))return;
        long now=runtime.nanos.getAsLong();
        if(!group.isAdministrator())return;
        if(!ownRenewalChecked||now>=lastOwnRenewalCheck&&now-lastOwnRenewalCheck>=3_600_000_000_000L){
            ownRenewalChecked=true;lastOwnRenewalCheck=now;
            try{
                var renewed=group.state.renewOwnCertificate(group.certificate,group.handshakeSecret,group.identitySecret,group.administratorSecret);
                if(renewed!=null){saving(()->store.saveLocalRenewal(group,renewed));endpoint.updateLocalCertificate(renewed);}
            }catch(Exception e){log("LAN_RENEWAL_REJECTED");}
        }
        if(group.peerCertificate==null||renewalAttempted&&(now<lastRenewalAttempt||now-lastRenewalAttempt<5_000_000_000L))return;
        byte[] peer=Crypto.blake2s(group.peerCertificate.field(0)),session=endpoint.sessionId(peer),pending=group.pendingRenewal(peer);
        try {
            if(session==null)return;
            if(pending==null&&!ProofRequests.due(group.peerCertificate,clock.millis()))return;
            renewalAttempted=true;lastRenewalAttempt=now;
            if(pending!=null&&pending[0]==10&&AdminRecords.decode(pending).format()==1)return;
            if(pending!=null&&Crypto.equal(session,deliverySessions.get(renewalPeer(peer)))) {
                endpoint.sendIfSession(peer,session,RenewalMessage.pendingValue(pending).encode(),CorePersistenceCoordinator.Operation.RENEWAL);return;
            }
            var request=renewalCandidate(()->proofRequests.begin(peer,session,group.peerCertificate,Crypto.ed25519Public(group.administratorSecret),RenewalMessage.Reason.AUTO_RENEWAL,null));
            if(request==null)return;
            if(group.peerCertificate.identityProofFormat()!=2){endpoint.sendIfSession(peer,session,request.encode(),CorePersistenceCoordinator.Operation.RENEWAL);return;}
            var certificate=pending==null?group.state.issueCertificateRenewal(group.peerCertificate,group.peerCertificate.field(2),group.administratorSecret,
                    RenewalMessage.Reason.AUTO_RENEWAL,null):AdminRecords.decode(LanGroup.renewalCertificate(pending));
            publishDelivery(peer,session,RenewalMessage.delivery(request,certificate.encode()));
        }catch(Exception failure){log("LAN_RENEWAL_REJECTED");}
        finally{Crypto.wipe(peer);Crypto.wipe(session);Crypto.wipe(pending);}
    }
    /** 答え212。管理者が始めたセッションごとに1回、自分の証明書をFIRSTで示す。 */
    static List<byte[]> memberFirstTargets(LanGroup group,List<AdminRecords.Record> peers) {
        var result=new ArrayList<byte[]>();var list=group.state.administrators();
        if(!list.hasAdminBindings()&&list.entries().size()==1) {
            if(group.peerCertificate!=null&&list.hasEntry(group.urlAdmin))result.add(Crypto.blake2s(group.peerCertificate.field(0)));
            return result;
        }
        for(var cert:peers) {
            byte[] member=Crypto.blake2s(cert.field(0));
            try{group.state.verifyCertificate(cert,cert.field(1));}catch(SecurityException invalid){continue;}
            for(var binding:list.bindings())if(binding.state()==AdminBinding.State.BOUND&&Crypto.equal(binding.memberId(),member)
                    &&Crypto.equal(binding.identityKey(),cert.field(0))){result.add(member);break;}
        }return result;
    }
    private static final class MemberFirst {
        byte[] session;long observed;boolean started;
        MemberFirst(byte[] session,long observed){this.session=session.clone();this.observed=observed;}
    }
    private final Map<String,MemberFirst> memberFirst=new HashMap<>();
    private void showMemberFirst() {
        if(group.isAdministrator()||!permits(CorePersistenceCoordinator.Operation.RECONNECT))return;
        var certificates=new ArrayList<AdminRecords.Record>();for(var peer:endpoint.knownPeers())certificates.add(peer.certificate());
        var targets=memberFirstTargets(group,certificates);var retained=new HashSet<String>();
        for(byte[] peer:targets) {
            byte[] session=endpoint.sessionId(peer);String key=renewalPeer(peer);
            try {
                if(session==null||!endpoint.isPeerInitiatedSession(peer,session))continue;
                retained.add(key);long now=runtime.nanos.getAsLong();var entry=memberFirst.get(key);
                if(entry==null||!java.util.Arrays.equals(entry.session,session)) {
                    if(entry!=null)Crypto.wipe(entry.session);entry=new MemberFirst(session,now);memberFirst.put(key,entry);
                }
                if(entry.started||now<entry.observed||now-entry.observed<ProofRequests.RETRY_NANOS)continue;
                try{entry.started=endpoint.startIfPermitted(peer,session);}
                catch(IllegalStateException waiting){/* 次のpollで核の制限を確かめる。 */}
            }finally{Crypto.wipe(peer);Crypto.wipe(session);}
        }
        memberFirst.entrySet().removeIf(entry->{if(retained.contains(entry.getKey()))return false;Crypto.wipe(entry.getValue().session);return true;});
    }
    /**
     * 入り直しのあとに管理者から始める握手の予定（メモリだけ）。
     * <p>
     * The plan for the administrator-started handshake after a rejoin (memory only).
     */
    private RejoinStart rejoinStart;
    /**
     * 今の口の核の表に、保存した相手（{@code group.peerCertificate}）が入っているかもしれないか。
     * 枠が有効なまま口を開けたとき・加入で覚えたとき・セッションができたときに true にし、口を閉じると false にする。
     * <p>
     * Whether the current endpoint's core table may hold the saved peer ({@code group.peerCertificate}).
     * Set to true when the endpoint opens with a valid slot, when the peer is remembered on joining, or when a session
     * is established; set to false when the endpoint closes.
     */
    private boolean peerInCore;
    /**
     * 入り直しの返事のあとの、管理者から始める握手の予定を置き換える（04 §4.4、DTAK-26 の案 (1)）。
     * <p>
     * Replaces the plan for the administrator-started handshake after a rejoin reply (04 §4.4, DTAK-26 option (1)).
     *
     * @param next 新しい予定。作らなかったときは null。The new plan, or null when none was made.
     */
    private void planRejoinStart(RejoinStart next){
        if(rejoinStart!=null)rejoinStart.close();
        rejoinStart=next;
    }
    /**
     * 予定どおりに 1 通目を送り直す。セッションができたとき、90 秒たったとき、核が断ったときにやめる。
     * 番地・鍵・例外の文は記録しない。
     * <p>
     * Resends the first message as planned. Stops when a session exists, after 90 seconds, or when the core refuses.
     * Addresses, keys and exception texts are not logged.
     */
    private void pollRejoinStart(){
        RejoinStart plan=rejoinStart;
        if(plan==null||endpoint==null)return;
        UdpEndpoint current=endpoint;byte[] peer=plan.peer();
        try{
            boolean first=!plan.sent();
            boolean keep=!current.isEstablished(peer)&&plan.poll(runtime.nanos.getAsLong(),(id,key,address)->current.startDiscoveredIfPermitted(id,key,address));
            if(first&&plan.sent())log("LAN_REJOIN_ADMIN_START");
            if(!keep)planRejoinStart(null);
        }finally{Crypto.wipe(peer);}
    }
    private void startPeer(){
        if(group==null||endpoint==null||group.peerCertificate==null||!permits(CorePersistenceCoordinator.Operation.RECONNECT))return;
        byte[] peer=Crypto.blake2s(group.peerCertificate.field(0));
        if(group.state.localCertificateReason(group.peerCertificate,group.peerCertificate.field(1))!=UdpEndpoint.CloseReason.RUNNING)return;
        try{if(!endpoint.isEstablished(peer)){connectBegan=runtime.millis();endpoint.startIfPermitted(peer,CorePersistenceCoordinator.Operation.RECONNECT);reconnect.retry(runtime.nanos.getAsLong());}}
        catch(RuntimeException e){reconnect.retry(runtime.nanos.getAsLong());}
    }

    private void discard(JoinOperation operation){
        try{var stage=operation.staged.getAndSet(null);if(stage!=null)stage.abort();}
        catch(Exception e){throw new IllegalStateException("仮の保存を消せません");}
        finally{operation.close();}
    }
    /** futureとcloseのどちらが先でも、この処理で加入を片付ける。 */
    private void failedJoin(){
        JoinOperation operation=joiningOperation;
        restoreFailedJoin(operation==null?null:operation.previous,operation==null?null:operation.priorReconnect,false,operation!=null&&operation.invalidStopMarker);
    }
    private void restoreFailedJoin(LanGroup previous,ReconnectSupervisor prior,boolean clockFailure){restoreFailedJoin(previous,prior,clockFailure,false);}
    /**
     * 入り直しの失敗のあと前のグループに戻す。仮の保存で停止印の破損に気づいていたら、前のグループにも止める印を立て、口を開き直さない（DTAK-20。04 §4.5）。
     * <p>
     * Return to the previous group after a failed rejoin. If staging found a broken stop marker, set the stop flags on the previous group too and do not reopen the endpoint (DTAK-20, 04 §4.5).
     *
     * @param previous 前のグループ。新規の加入なら null。The previous group, or null for a new join.
     * @param prior 前のつなぎ直しの状態。The previous reconnect state.
     * @param clockFailure 時計の失敗なら true。True for a clock failure.
     * @param brokenMarker 停止印の破損に気づいたなら true。True when a broken stop marker was found.
     */
    private void restoreFailedJoin(LanGroup previous,ReconnectSupervisor prior,boolean clockFailure,boolean brokenMarker){
        stopNetwork();
        if(previous!=null){
            group=previous;reconnect.restore(prior);
            if(brokenMarker){previous.storageBlocked=true;previous.invalidStopMarker=true;invalidStopMarker=true;storageStopped=true;reconnect.stop();}
            else if(!certificateExpired)try{openMember();}catch(Exception e){reconnect.stop();releaseGroup();}
        }else releaseGroup();
        if(ready)message=clockFailure?CLOCK:previous!=null&&certificateExpired?EXPIRED:JOIN_FAILED;
        main.accept(()->{if(!stopped)ui.hideSensitive();});
    }
    private void stopNetwork(){
        if(recoveringNetwork&&recoveryCannotContinue())recoveryUnavailable=true;
        if(persistence!=null&&persistence.stopReason()==CorePersistenceCoordinator.StopReason.COMMITTED_NOT_APPLIED)committedNotApplied=true;
        cancelPreparation();
        clearAdministration();refreshManagement=false;windowRetry=false;stageTwoFinished=false;
        if(recovery!=null){recovery.close();recovery=null;}
        if(roster!=null){roster.close();roster=null;}managedSessions=null;recoveringNetwork=false;
        persistence=null;managementUnion=null;managementClock=null;joining=false;proofRequests.close();
        for(var entry:memberFirst.values())Crypto.wipe(entry.session);memberFirst.clear();
        // 入り直しのあとの管理者の始動の予定もメモリから消す。
        // Also wipe the plan for the administrator start after a rejoin from memory.
        planRejoinStart(null);peerInCore=false;
        for(byte[] session:deliverySessions.values())Crypto.wipe(session);deliverySessions.clear();
        // callbackは同じworkerへキューを置くだけなので、ここからcloseを待てる。
        generation.incrementAndGet();
        if(sync!=null){sync.close();sync=null;}
        inbox.clear();
        source.clear();captureBaseline.clear();importExternal=null;syncReceived=Set.of();importStatus.clear();main.accept(runtime.cot::stop);
        if(endpoint!=null){endpoint.close();endpoint=null;}else if(invitation!=null)invitation.close();
        // 順序: 端点（ポート）を止める → DHT のメモリを捨てる → 保存の消去は呼び出し側が最後に行う（答え 196 (9)）。
        stopDht();
        boolean fatal=false;
        if(joiningOperation!=null){JoinOperation operation=joiningOperation;joiningOperation=null;fatal=operation.fatal;discard(operation);}
        invitation=null;bound=null;established=false;connectBegan=0;
        if(invitationSecrets!=null){for(byte[] secret:invitationSecrets)Crypto.wipe(secret);invitationSecrets=null;}
        if(fatal)throw new IllegalStateException("加入結果を保存・検査できません");
    }
    private void publish(){publish(false);}
    private void publish(boolean failure){
        if(stopped||(mainFailed.get()&&(!failure||mainFailurePublished)))return;
        if(mainFailed.get())mainFailurePublished=true;
        rememberPublicGroup();pruneRestored();boolean hasWifi=selection()!=null,member=savedMember;
        String stop=managementStopText();String shownMessage=stop.isEmpty()?message:stop;
        String text="DistribuTAK "+BuildConfig.VERSION_NAME+"\n"+selfCheck+"\nWi-Fi IPv4: "+(hasWifi?"利用可能":"なし／選べません")+"\n"+shownMessage;
        if(member){
            if(stop.isEmpty())text+=publicGroup;
            if(stop.isEmpty()&&(!administrator||publicExpiry>clock.millis()))text+="\n"+CertificateStatus.text(publicExpiry,clock.millis(),publicRenewals);
            text+="\nセッション: "+(established?"確立":endpoint==null?"停止":"待機／握手中");
        }
        int unknown=unknownCount();
        if(unknown>0&&stop.isEmpty())text+="\n対応のない管理者: "+unknown+" 件";
        if(stop.isEmpty())text+=stageTwoText();
        if(returnedRestoredKey()!=null)text+="\n"+RESTORED_KEY_RETURNED;
        if(revokedPeerForgotten)text+="\n相手は失効しました";
        if(group!=null&&group.signerRemovedPeerForgotten)text+="\n"+SIGNER_REMOVED_PEER;
        if(keyMissed)text+="\n新しいグループの鍵があるようです。管理者の新しい招待を読んでください";
        if(!storageWarning.isEmpty())text+="\n"+storageWarning;
        // 位置を送るかの選択（9 章の 43）。グループに入っているときと、読めないときだけ出す。
        // The position choice (chapter 9 item 43). Shown only while in a group, or when it is unreadable.
        if(position==PositionChoice.Reading.UNREADABLE)text+="\n"+PositionChoice.UNREADABLE;
        else if(member)text+="\n"+(position.sends()?POSITION_SENDING:POSITION_QUIET);
        if(store!=null&&store.largeState())text+="\n保存の大きさが512KiBを超えています";
        text+="\n試験DATA 送信: "+tx+" 受信: "+rx+" 拒否: "+reject;
        if(sync!=null)importStatus.expired(sync.externalExpired());
        importStatus.attempts(runtime.cot.importAttempts());
        text+=runtime.cot.diagnostics()+importStatus.text(sync==null?-1:sync.externalImportsSkipped());
        String mapStatus=runtime.cot.captureStatus();if(!mapStatus.isEmpty())text+="\n"+mapStatus;
        if(syncUidLimitReached)text+="\nCoT の識別子が4096件の上限に達しました。新しい識別子は同期できません。";
        if(externalLimitReached)text+="\n外来の印が65536件の上限に達しました。新しい識別子は同期できません。";
        if(sync!=null){var counts=sync.statistics();text+="\n同期 送信: "+counts.sent()+" 受信: "+counts.received()+" 拒否: "+counts.rejected()+" 不明: "+counts.unknown()+" 上限: "+counts.capacity()+"\n時計待ち: "+counts.clockBlocked()+" 再送: "+counts.retries()+" 失敗: "+counts.failed();}
        boolean dhtOn=dht!=null&&dht.active();
        if(dhtOn){
            text+="\nDHT 経路表: "+dht.routingSize()+" 預かり: "+dht.storedRecords()+" 検証で拒否: "+dht.refusedRecords();
            String result=dht.result();if(result!=null)text+="\n"+result;
        }
        Status status=new Status(text,ready,hasWifi,member,savedAdmin,busy||joining||managementBusy,endpoint!=null,store!=null&&store.erased(),store!=null&&store.erasing(),store==null?0:store.port(),certificateExpired||keyMissed,administrator&&savedMember&&!savedAdmin,dhtOn);
        status.unknown=unknown;status.operationsReady=stop.isEmpty();
        status.managementAdmin=group!=null&&group.isAdministrator()&&group.state.administrators().hasEntry(Crypto.ed25519Public(group.administratorSecret));
        status.backup=member&&administrator;
        status.restore=member&&!status.managementAdmin&&endpoint!=null&&dhtOn;
        status.stageTwo=stageTwoReady()&&endpoint!=null&&dhtOn;
        status.peer=member&&endpoint!=null&&dhtOn;
        status.position=position.sends();status.positionChoice=member&&store!=null;
        main.accept(()->{if(!stopped)ui.render(status);});
    }
    @Override public void close(){closeThen(clean->{});}
    /**
     * 通信を止めてグループを手放したあとで、同じ作業スレッドの最後の仕事として after を走らせ、作業スレッドを閉じる。
     * 2 つ目からのグループを消去するときに、止まる前に保存を消さないために使う（04 §8.4）。
     * after には、通信を止めて手放すまでが例外なく済んだかを渡す（済まなくても after は走る）。止め方と、1 つ目の close の動きは変えない。
     * <p>
     * After stopping the network and releasing the group, runs after as the last task on the same worker, then closes the worker.
     * Used when erasing a second or later group, so the store is never deleted before it stops (04 §8.4).
     * after receives whether stopping and releasing finished without an exception (after runs even when they did not). The stopping steps and the first group's close are unchanged.
     * @param after 止めたあとに走らせる仕事。引数は止め切れたか。The task to run after stopping; its argument tells whether stopping succeeded.
     * @return 閉じ始めたら true。すでに閉じていたら false（after は走らない）。True when closing started; false when already closed (after does not run).
     */
    synchronized boolean closeThen(java.util.function.Consumer<Boolean> after){
        if(stopped)return false;
        stopped=true;generation.incrementAndGet();
        worker.execute(()->{
            boolean[] clean={false};
            try {
                boolean network=true;
                try{stopNetwork();}catch(RuntimeException e){network=false;log("LAN_STOPPED");}
                finally{try{if(wifi!=null)wifi.close();}finally{releaseGroup();}}
                clean[0]=network;
            }finally{after.accept(clean[0]);}
        });worker.close();
        return true;
    }
}
