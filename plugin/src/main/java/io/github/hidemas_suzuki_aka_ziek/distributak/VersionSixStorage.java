// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * 管理世代を先に確定し、state の参照だけを原子的に切り替える。
 * <p>
 * Commits management generations first, atomically switching only the state reference.
 */
final class VersionSixStorage {
    private static final byte[] PURPOSE="DistribuTAK/state-candidate/v6".getBytes(StandardCharsets.US_ASCII);
    private final StateEnvelope stateEnvelope,managementEnvelope;
    private final ManagementFiles files;
    private final StopMarker marker;
    private Candidate pending;
    private LanGroup owner;
    VersionSixStorage(StateEnvelope envelope,ManagementFiles files,StopMarker marker){
        stateEnvelope=envelope;managementEnvelope=envelope.withMaximum(ManagementState.MAX_ENVELOPE_BYTES);this.files=files;this.marker=marker;
    }
    ManagementState read(long generation,byte[] digest)throws Exception{
        byte[] wire=files.read(generation),plain=null;
        try{if(!Crypto.equal(Crypto.blake2s(wire),digest))throw new IOException("管理ファイルの参照が違います");
            plain=managementEnvelope.open(wire);return ManagementState.decode(plain);
        }finally{Crypto.wipe(wire);Crypto.wipe(plain);}
    }
    static final class Candidate implements AutoCloseable {
        final long sequence;final ManagementState management;final byte[] state,wire,digest,key;final long keyVersion;
        final boolean removesAdministrator;
        // 保存した相手を、この候補で捨てるか差し替えるか（署名者が候補の一覧に居ない。差し替えは replacement があるとき。04 §4.5）。
        // Whether this candidate drops or replaces the saved peer (its signer is absent from the candidate list; replaced when replacement is set, 04 §4.5).
        final boolean dropsPeer;
        // dropsPeer のとき、捨てずに差し替える相手の証明書（出し直した更新待ちか名簿の証明書。無ければ null で捨てる。04 §4.5）。
        // When dropsPeer, the certificate that replaces the peer instead of dropping it (the reissued pending renewal or roster certificate; null drops it, 04 §4.5).
        final AdminRecords.Record replacement;
        // この候補で書く戻した鍵の覚え（候補の一覧に段階 2 を待つ鍵が無ければ、外した鍵へ移したもの。04 §8.1）。
        // The restored-key memory written by this candidate (moved to the removed keys when the candidate list lacks the key waiting for stage 2, 04 §8.1).
        final LanGroup.RestoredMemory restored;
        Candidate(long sequence,ManagementState management,byte[] state,byte[] wire,byte[] digest,byte[] key,long keyVersion,boolean removesAdministrator,boolean dropsPeer,AdminRecords.Record replacement,LanGroup.RestoredMemory restored){
            this.sequence=sequence;this.management=management;this.state=state;this.wire=wire;this.digest=digest;this.key=key==null?null:key.clone();this.keyVersion=keyVersion;
            this.removesAdministrator=removesAdministrator;this.dropsPeer=dropsPeer;this.replacement=replacement;this.restored=restored;
        }
        public void close(){Crypto.wipe(state);Crypto.wipe(wire);Crypto.wipe(digest);Crypto.wipe(key);}
    }
    private Candidate prepare(LanGroup group,AdminRecordStore.Snapshot snapshot,CorePersistenceCoordinator.PersistenceRequest request,
                              byte[] key,long keyVersion,Map<String,long[]> reservations,List<byte[]> outgoing)throws Exception {
        return prepare(group,snapshot,request,key,keyVersion,reservations,outgoing,null,null);
    }
    private Candidate prepare(LanGroup group,AdminRecordStore.Snapshot snapshot,CorePersistenceCoordinator.PersistenceRequest request,
                              byte[] key,long keyVersion,Map<String,long[]> reservations,List<byte[]> outgoing,MemberDirectory directory,Map<String,String> labels)throws Exception {
        return prepare(group,snapshot,request,key,keyVersion,reservations,outgoing,directory,labels,null);
    }
    private Candidate prepare(LanGroup group,AdminRecordStore.Snapshot snapshot,CorePersistenceCoordinator.PersistenceRequest request,
                              byte[] key,long keyVersion,Map<String,long[]> reservations,List<byte[]> outgoing,MemberDirectory directory,Map<String,String> labels,byte[] secret)throws Exception {
        long seq=Math.addExact(group.saveSeq,1),generation=files.nextGeneration();
        var management=ManagementState.candidate(group,generation,snapshot,group.clock);
        if(directory!=null){management=management.directory(directory,labels);
            for(byte[] encoded:management.roster)group.state.verifyStoredCertificateEvidence(AdminRecords.decode(encoded));}
        // 差し替え先は、この候補で書く名簿からも探すので、名簿を決めたあとで決める（04 §4.5）。
        // The replacement is also looked for in the roster this candidate writes, so it is decided after the roster is fixed (04 §4.5).
        var effects=Effects.of(group,management);
        boolean removesAdministrator=effects.removesAdministrator,dropsPeer=effects.dropsPeer;var replacement=effects.replacement;var memory=effects.restored;
        if(removesAdministrator)secret=new byte[0];
        if(reservations!=null||outgoing!=null)management=new ManagementState(generation,snapshot,management.union,management.roster,management.legacyPermissions,
                management.aliases,reservations==null?management.reservations:reservations,outgoing==null?management.outgoing:outgoing,management.legacyAdministratorBasis,management.stopReason,management.checkpoint);
        boolean newCheckpoint=management.checkpoint==null||request!=null&&request.received();
        if(newCheckpoint){
            var previous=request!=null&&request.recovery()?marker.inspect().target():null;
            if(request!=null&&request.recovery()&&(previous==null||request.requirement().version()!=previous.requiredVersion()
                    ||!Crypto.equal(request.requirement().digest(),previous.revocationDigest())))throw new IOException("復旧要件が違います");
            long number=management.checkpoint==null?1:Math.addExact(management.checkpoint.number,1);
            var received=request==null?AdminRecords.decode(snapshot.revocations()):request.revocations();
            var target=new StopMarker.Target(seq,received.version(),new byte[32],CorePersistenceCoordinator.revocationDigest(management.union),previous==null?StopMarker.RECEIVED:StopMarker.RECOVERY);
            management=management.checkpoint(new ManagementState.Checkpoint(number,generation,snapshot.records().size(),snapshot.administratorVersion(),snapshot.revocationVersion(),
                    snapshot.revocations(),received.encode(),target,previous,previous==null?null:request.requirement().subjects()));
            if(previous!=null&&previous.candidateLess())management=management.checkpoint(management.checkpoint.basis(group.state.snapshot()));
            byte[] canonicalState=encode(group,management,seq,new byte[32],key,keyVersion,secret,dropsPeer,replacement,memory),canonicalManagement=management.encode(true);
            byte[] digest;
            try{digest=candidateDigest(canonicalState,canonicalManagement);}finally{Crypto.wipe(canonicalState);Crypto.wipe(canonicalManagement);}
            management=management.checkpoint(management.checkpoint.digest(digest));Crypto.wipe(digest);
        }
        byte[] plain=management.encode(false),wire=null,state=null;
        try{
            wire=managementEnvelope.seal(plain);byte[] digest=Crypto.blake2s(wire);
            state=encode(group,management,seq,digest,key,keyVersion,secret,dropsPeer,replacement,memory);
            var checked=management;
            boolean selfRevoked=management.union.stream().anyMatch(id->Crypto.equal(id,group.id()));
            if(!selfRevoked)try(var restored=LanGroup.decode(state,group.clock,true,(g,d)->checked)){
                if(!ManagementState.sameSnapshot(restored.state.snapshot(),snapshot))throw new IOException("保存候補の管理状態が違います");
            }
            return new Candidate(seq,management,state,wire,digest,key,keyVersion,removesAdministrator,dropsPeer,replacement,memory);
        }catch(Exception e){Crypto.wipe(wire);Crypto.wipe(state);throw e;}finally{Crypto.wipe(plain);}
    }
    private void checkSpace(Candidate candidate)throws IOException{
        if(!files.hasSpace(Math.addExact(candidate.wire.length,Math.addExact(2L*(candidate.state.length+38),StopMarker.BYTES+StateSettings.MAX_BYTES*2L))))
            throw new IOException("保存先の空きが足りません");
    }
    static byte[] candidateDigest(byte[] state,byte[] management)throws IOException{
        try(var buffer=new WipingOutput();var out=new DataOutputStream(buffer)){
            out.writeInt(PURPOSE.length);out.write(PURPOSE);out.writeInt(state.length);out.write(state);out.writeInt(management.length);out.write(management);
            byte[] bytes=buffer.toByteArray();try{return Crypto.blake2s(bytes);}finally{Crypto.wipe(bytes);}
        }
    }
    private static byte[] encode(LanGroup group,ManagementState management,long sequence,byte[] digest,byte[] key,long version)throws IOException{
        return encode(group,management,sequence,digest,key,version,null,false,null,group.restored);
    }
    private static byte[] encode(LanGroup group,ManagementState management,long sequence,byte[] digest,byte[] key,long version,byte[] secret,boolean withoutPeer,
                                 AdminRecords.Record replacement,LanGroup.RestoredMemory restored)throws IOException{
        long old=group.saveSeq;group.saveSeq=sequence;
        try{return secret==null?group.encodeSix(management,management.generation,digest,key,version,withoutPeer,replacement,restored):
                group.encodeMembership(management,management.generation,digest,secret,withoutPeer,replacement,restored);}finally{group.saveSeq=old;}
    }
    synchronized int saveMembership(LanGroup group,StateEnvelope.AtomicTarget target,AdminRecordStore.Snapshot snapshot,byte[] secret)throws Exception{
        if(pending!=null||group.storageBlocked)throw new IllegalStateException("保存を待たせています");
        if(secret.length!=0&&secret.length!=32)throw new IllegalArgumentException("保存候補を確かめられません");
        try(var candidate=prepare(group,snapshot,null,null,group.keyVersion,null,null,null,null,secret.length==0?null:secret)){
            return commit(group,candidate,target);
        }
    }
    synchronized int save(LanGroup group,StateEnvelope.AtomicTarget target)throws Exception{
        if(pending!=null||group.storageBlocked)throw new IllegalStateException("保存を待たせています");
        try(var candidate=prepare(group,group.state.snapshot(),null,null,group.keyVersion,null,null)){return commit(group,candidate,target);}
    }
    synchronized int saveDirectory(LanGroup group,StateEnvelope.AtomicTarget target,MemberDirectory directory,Map<String,String> labels)throws Exception{
        if(pending!=null||group.storageBlocked)throw new IllegalStateException("保存を待たせています");
        try(var candidate=prepare(group,group.state.snapshot(),null,null,group.keyVersion,null,null,directory,labels)){return commit(group,candidate,target);}
    }
    /**
     * 旧形式の初期化の前に印を調べる。起動前の検査と同じ条件で壊れていれば、止める印を立ててから拒否する（DTAK-20。04 §4.5）。
     * <p>
     * Inspect the marker before legacy initialization. If it is broken under the same condition as the startup check, set the stop flags and then refuse (DTAK-20, 04 §4.5).
     *
     * @param group 旧形式のグループ。The legacy group.
     * @param target 初期化する停止印の内容。The stop marker target to initialize.
     * @throws IOException 印が壊れているか、確保に失敗したとき。When the marker is broken or allocation fails.
     */
    private void initialize(LanGroup group,StopMarker.Target target)throws IOException{
        if(legacyMarkerBroken(group)){group.storageBlocked=true;group.invalidStopMarker=true;throw new IOException("停止の印を確認できません");}
        marker.initializeMigration(target);
    }
    /**
     * 旧形式で、印が INVALID で初期確保の途中とも認めないかを返す。起動前の検査と初期化の前で同じ判定を使う。
     * <p>
     * Returns whether a legacy marker is INVALID and not accepted as an interrupted initial allocation. The startup check and pre-initialization use the same decision.
     *
     * @param group 旧形式のグループ。The legacy group.
     * @return 止めるべきなら true。True when it must stop.
     * @throws IOException 印を読めないとき。When the marker cannot be read.
     */
    private boolean legacyMarkerBroken(LanGroup group)throws IOException{
        return marker.inspect().status()==StopMarker.Status.INVALID&&!marker.canInitializeMigration(group.state.revocations().version(),
                CorePersistenceCoordinator.revocationDigest(group.state.revokedSubjects()));
    }
    synchronized void prepareNetwork(LanGroup group)throws Exception{
        if(group.storageBlocked||group.recoveryRequirement!=null)throw new IOException("通常通信を開始できません");
        if(group.management!=null){inspect(group);if(group.storageBlocked)throw new IOException("停止の印を確認できません");return;}
        try(var candidate=prepare(group,group.state.snapshot(),null,null,group.keyVersion,null,null)){initialize(group,candidate.management.checkpoint.target);}
    }
    synchronized Candidate stage(LanGroup group)throws Exception{
        if(pending!=null||group.storageBlocked)throw new IllegalStateException("失効の保存中です");
        var candidate=prepare(group,group.state.snapshot(),null,null,group.keyVersion,null,null);
        try{
            // 仮の保存は今のグループの符号と照合するので、相手を捨てる・差し替える候補は作らない（今までどおり断る）。
            // A staged save is matched against the current group's encoding, so a candidate that drops or replaces the peer is refused as before.
            if(candidate.dropsPeer)throw new IOException("保存候補の相手が違います");
            checkSpace(candidate);
            if(group.management==null)initialize(group,candidate.management.checkpoint.target);
            files.write(candidate.management.generation,candidate.wire);return candidate;
        }catch(Exception e){candidate.close();throw e;}
    }
    synchronized void stagedCommitted(LanGroup group,Candidate candidate){install(group,candidate);}
    /**
     * 保存する候補の一覧から決まる、同じ保存で行うこと（04 §4.5・§8.1）。候補の一覧の鎖の復元は 1 回にまとめる。
     * <ul>
     * <li>removesAdministrator: 自分の管理者の鍵が候補の一覧に無い（所属欄の管理者署名鍵を空にする）。</li>
     * <li>dropsPeer: 保存した相手の証明書の署名者が候補の一覧に居ない（2026-12-05 の利用者の決定。その相手を同じ保存で捨てる）。
     * ほかの検査（失効・期限・握手の鍵・番地など）は見ない。それらの失敗では捨てず、今までどおり読み戻しの検査で断る。</li>
     * <li>replacement: dropsPeer のとき、その相手の出し直しの証明書（更新待ちか、候補の名簿）が、候補の一覧で {@link #replacement} の検査を通るなら、捨てずにそれへ差し替える（2026-12-05 の利用者の決定）。</li>
     * <li>restored: 段階 2 を待つ戻した鍵が候補の一覧に無ければ、外した鍵へ移した覚え（2026-12-05 の利用者の決定 A）。自分の管理者の鍵が候補の一覧に無いときは、段階 2 を待つ鍵を忘れた覚え（段階 1 の保存ではまだ管理者でないので、ここでは見ない）。</li>
     * </ul>
     * <p>
     * What the same save does, decided by the candidate list being saved (04 §4.5 and §8.1). The candidate list's chain is restored only once.
     * <ul>
     * <li>removesAdministrator: this device's administrator key is absent from the candidate list (the membership's administrator signing key is emptied).</li>
     * <li>dropsPeer: the signer of the saved peer's certificate is absent from the candidate list (the user's decision of 2026-12-05; that peer is dropped in the same save).
     * Other checks (revocation, expiry, handshake key, address, ...) are not looked at here. Their failures do not drop the peer and are refused by the read-back check as before.</li>
     * <li>replacement: when dropsPeer, if that peer's reissued certificate (a pending renewal or one in the candidate roster) passes the {@link #replacement} check under the candidate list, the peer is replaced with it instead of being dropped (the user's decision of 2026-12-05).</li>
     * <li>restored: when the candidate list lacks the restored key waiting for stage 2, the memory with that key moved to the removed keys (the user's decision A of 2026-12-05). When this device's administrator key is absent from the candidate list, the memory without the pending key (at the stage-1 save this device is not yet an administrator, so that is not checked here).</li>
     * </ul>
     */
    private static final class Effects {
        final boolean removesAdministrator,dropsPeer;final AdminRecords.Record replacement;final LanGroup.RestoredMemory restored;
        private Effects(boolean removesAdministrator,boolean dropsPeer,AdminRecords.Record replacement,LanGroup.RestoredMemory restored){
            this.removesAdministrator=removesAdministrator;this.dropsPeer=dropsPeer;this.replacement=replacement;this.restored=restored;
        }
        static Effects of(LanGroup group,ManagementState candidate){
            // 管理者でなく、保存の相手も戻した鍵の覚えも無い端末では、どれも変わらないので鎖の復元を省く。
            // On a device that is not an administrator and has neither a saved peer nor restored-key memory, nothing changes, so the chain restore is skipped.
            if(!group.isAdministrator()&&group.peerCertificate==null&&group.restored.empty())return new Effects(false,false,null,group.restored);
            var state=LanGroup.restore(group.groupId,group.urlAdmin,candidate.snapshot,group.clock);
            try{
                var list=state.administrators();var restored=group.restored;byte[] pending=restored.key();
                boolean removesAdministrator=group.isAdministrator()&&!list.hasEntry(Crypto.ed25519Public(group.administratorSecret));
                if(pending!=null&&!list.hasEntry(pending))restored=restored.removingPending();
                else if(pending!=null&&removesAdministrator)restored=restored.withoutPending();
                boolean dropsPeer=group.peerCertificate!=null&&!list.hasEntry(group.peerCertificate.signer());
                return new Effects(removesAdministrator,dropsPeer,dropsPeer?replacement(group,state,candidate.roster):null,restored);
            }finally{state.clear();}
        }
        /**
         * 署名者が外れた保存の相手の差し替え先（04 §4.5。2026-12-05 の利用者の決定）。差し替え先を探す場所はここだけにする。
         * 出し直しの証明書として、その相手の更新待ち（{@code pendingRenewals}）と、この候補で書く名簿（{@code roster}。オンラインの「管理者を外す」・段階 2 の出し直しはここに入る）を見る。
         * どれも、同じ身元で、保存した証明書より新しく、候補の一覧に居る管理者の署名で、
         * 候補の一覧に対する証明書の検査（{@code validate} と同じ {@code verifyCertificate}。期限は緩めない。失効・台数なども同じ）に通るときだけ使う。
         * 通るものが複数あれば、発行が最も新しいものを返す。無いとき・どれも通らないときは null（その相手を捨てる）。
         * <p>
         * The replacement for a saved peer whose signer left (04 §4.5, the user's decision of 2026-12-05). This is the only place that looks for it.
         * As reissued certificates, the peer's pending renewal ({@code pendingRenewals}) and the roster this candidate writes ({@code roster}; the online "remove administrator" and stage-2 reissues go there) are examined.
         * Each is used only when it has the same identity, is newer than the saved certificate, is signed by an administrator in the candidate list,
         * and passes the certificate check against the candidate list (the same {@code verifyCertificate} as {@code validate}; expiry is not relaxed; revocation, group size and the rest are the same).
         * When several pass, the one issued last is returned. Otherwise (none, or none passes) null is returned and the peer is dropped.
         */
        static AdminRecords.Record replacement(LanGroup group,AdminState candidate,List<byte[]> roster){
            var peer=group.peerCertificate;byte[] id=Crypto.blake2s(peer.field(0)),pending=group.pendingRenewal(id);
            try{
                var found=new ArrayList<byte[]>();
                if(pending!=null)found.add(pending);
                found.addAll(roster);
                AdminRecords.Record best=null;
                for(int i=0;i<found.size();i++){
                    var renewal=valid(found.get(i),pending!=null&&i==0,peer,candidate);
                    if(renewal!=null&&(best==null||renewal.issuedAt()>best.issuedAt()))best=renewal;
                }
                return best;
            }finally{Crypto.wipe(id);Crypto.wipe(pending);}
        }
        /**
         * 出し直しの証明書（renewal なら更新待ちの形）を読み、差し替え先の条件をすべて満たせば返す。読めない・満たさないときは null（04 §4.5）。
         * <p>
         * Reads a reissued certificate (in the pending-renewal form when renewal) and returns it when it meets every condition of a replacement; null when it cannot be read or does not (04 §4.5).
         */
        private static AdminRecords.Record valid(byte[] encoded,boolean renewalForm,AdminRecords.Record peer,AdminState candidate){
            try{
                var renewal=AdminRecords.decode(renewalForm?LanGroup.renewalCertificate(encoded):encoded);
                if(renewal.kind()!=AdminRecords.Kind.CERTIFICATE||!Crypto.equal(renewal.field(0),peer.field(0))||renewal.issuedAt()<=peer.issuedAt()
                        ||!candidate.administrators().hasEntry(renewal.signer()))return null;
                candidate.verifyCertificate(renewal,peer.field(1),false);
                return renewal;
            }catch(RuntimeException invalid){return null;}
        }
    }
    private void install(LanGroup group,Candidate candidate){
        if(candidate.removesAdministrator){
            Crypto.wipe(group.administratorSecret);group.administratorSecret=new byte[0];
        }
        // 保存が確定したあとでだけメモリへ反映する（確定の前の失敗では、相手・番地・更新待ちが元のまま残る）。
        // Applied to memory only after the save is committed (on a failure before the commit, the peer, its address and the pending renewal stay as they were).
        if(candidate.dropsPeer){if(candidate.replacement!=null)group.replaceSignerRemovedPeer(candidate.replacement);else group.forgetSignerRemovedPeer();}
        group.restored=candidate.restored;
        group.saveSeq=candidate.sequence;group.management=candidate.management;group.managementGeneration=candidate.management.generation;
        Crypto.wipe(group.managementDigest);group.managementDigest=candidate.digest.clone();
        if(candidate.key!=null){Crypto.wipe(group.groupKey);group.groupKey=candidate.key.clone();group.keyVersion=candidate.keyVersion;}
    }
    private int commit(LanGroup group,Candidate candidate,StateEnvelope.AtomicTarget target)throws Exception {
        // 受信では active の確定後に空きを検査する。予約済みの印の書込みを妨げない。
        // For received changes, check space after active is committed, preserving writes to the reserved marker.
        checkSpace(candidate);
        if(group.management==null&&pending!=candidate)initialize(group,candidate.management.checkpoint.target);
        files.write(candidate.management.generation,candidate.wire);
        byte[] wire=stateEnvelope.seal(candidate.state);int size=wire.length;StateEnvelope.writeAtomic(wire,target);
        install(group,candidate);
        return size;
    }
    synchronized void cleanup(LanGroup group){try{files.cleanup(group.managementGeneration);}catch(IOException ignored){}}
    synchronized void inspectLegacy(LanGroup group)throws IOException{
        var current=marker.inspect();
        if(current.status()==StopMarker.Status.ACTIVE){block(group,current.target());return;}
        if(current.status()==StopMarker.Status.INVALID&&legacyMarkerBroken(group)){
            group.storageBlocked=true;group.invalidStopMarker=true;return;
        }
        if(current.status()==StopMarker.Status.CLEAR&&(!Crypto.equal(current.target().revocationDigest(),CorePersistenceCoordinator.revocationDigest(group.state.revokedSubjects()))
                ||current.target().requiredVersion()!=group.state.revocations().version()))group.storageBlocked=true;
    }
    private static void block(LanGroup group,StopMarker.Target target){
        group.storageBlocked=true;
        List<byte[]> subjects=group.state.revokedSubjects();
        if(target.candidateLess()){
            group.recoveryRequirement=CorePersistenceCoordinator.RecoveryRequirement.candidateLess(target.requiredVersion(),subjects);return;
        }
        if(!Crypto.equal(CorePersistenceCoordinator.revocationDigest(subjects),target.revocationDigest()))subjects=null;
        group.recoveryRequirement=new CorePersistenceCoordinator.RecoveryRequirement(target.requiredVersion(),target.revocationDigest(),subjects);
    }
    synchronized void inspect(LanGroup group)throws Exception {
        var current=marker.inspect();var cp=group.management.checkpoint;
        if(current.status()==StopMarker.Status.INVALID){group.storageBlocked=true;group.invalidStopMarker=true;return;}
        if(current.status()==StopMarker.Status.CLEAR){
            if(!cp.target.matches(current.target()))group.storageBlocked=true;
            return;
        }
        boolean exact=cp.target.matches(current.target());boolean recovery=cp.previous!=null&&cp.previous.sameRequirement(current.target());
        if((exact||recovery)&&group.saveSeq==cp.target.saveSeq()&&group.managementGeneration==cp.generation){
            byte[] state=encode(group,group.management,group.saveSeq,new byte[32],null,group.keyVersion),management=group.management.encode(true);
            boolean matches;
            try{matches=Crypto.equal(candidateDigest(state,management),cp.target.stateDigest());}finally{Crypto.wipe(state);Crypto.wipe(management);}
            if(matches){if(recovery)marker.active(cp.target);marker.clear(cp.target);return;}
        }
        block(group,current.target());
    }
    CorePersistenceCoordinator.PersistenceHooks hooks(LanGroup group,StateEnvelope.AtomicTarget target,Runnable settings){
        return new CorePersistenceCoordinator.PersistenceHooks(){
            public void active(CorePersistenceCoordinator.PersistenceRequest request){run(()->{
                synchronized(VersionSixStorage.this){
                    if(pending!=null)throw new IllegalStateException("失効の保存中です");
                    var existing=marker.inspect();
                    if(!request.recovery()&&(group.storageBlocked||existing.status()==StopMarker.Status.ACTIVE))
                        throw new IOException("停止の要件を保持します");
                    // 復旧（限定の口）は prepareNetwork を通らないので、ここで起動前の検査と同じ条件で印を調べる。
                    // 旧形式は初期確保の途中を除いた INVALID（DTAK-29）、版 6 は inspect と同じく INVALID なら止める（DTAK-37。04 §4.5）。
                    // Recovery (limited endpoint) skips prepareNetwork, so inspect the marker here under the same condition as the startup check.
                    // Legacy stops on INVALID except an interrupted initial allocation (DTAK-29); version 6 stops on INVALID like inspect (DTAK-37, 04 §4.5).
                    if(request.recovery()&&(group.management==null?legacyMarkerBroken(group):existing.status()==StopMarker.Status.INVALID)){
                        group.storageBlocked=true;group.invalidStopMarker=true;throw new IOException("停止の印を確認できません");
                    }
                    // 旧形式では領域だけを確保し、管理保存より先に新候補の active を書く。
                    // For legacy state, allocate only the region and write the new candidate's active marker before management persistence.
                    if(group.management==null&&!request.recovery())prepareNetwork(group);
                    try{pending=prepare(group,request.management(),request,null,group.keyVersion,null,null);}
                    catch(Exception failure){
                        // 候補を作れない上限超過も停止を残す。全ゼロは確定候補に一致しない記号。
                        // Persist a stop even when limits prevent a candidate; all zeroes are a sentinel that matches no committed candidate.
                        if(!request.recovery()&&ManagementState.limitExceeded(failure))
                            marker.active(new StopMarker.Target(group.saveSeq,request.revocations().version(),new byte[32],new byte[32],StopMarker.RECEIVED));
                        throw failure;
                    }
                    owner=group;
                    if(!request.recovery())marker.active(pending.management.checkpoint.target);
                }
            });}
            public void save(AdminRecordStore.Snapshot snapshot){saveSnapshot(snapshot,null,group.keyVersion,null,null);}
            public void save(CorePersistenceCoordinator.PersistenceRequest request){
                if(!request.received()){save(request.management());return;}
                run(()->{synchronized(VersionSixStorage.this){
                    if(pending==null||owner!=group||!ManagementState.sameSnapshot(pending.management.snapshot,request.management()))throw new IOException("保存候補が違います");
                    commit(group,pending,target);settings.run();
                }});
            }
            public void clear(CorePersistenceCoordinator.PersistenceRequest request){run(()->{synchronized(VersionSixStorage.this){
                if(pending==null||owner!=group||group.management!=pending.management)throw new IOException("確定候補が違います");
                var current=read(group.managementGeneration,group.managementDigest);
                if(!ManagementState.sameSnapshot(current.snapshot,request.management()))throw new IOException("確定内容が違います");
                if(request.recovery())marker.active(pending.management.checkpoint.target);
                marker.clear(pending.management.checkpoint.target);pending.close();pending=null;owner=null;
                group.storageBlocked=false;group.recoveryRequirement=null;cleanup(group);
            }});}
            public void saveAcceptedKey(AdminRecordStore.Snapshot snapshot,byte[] key,long version){saveSnapshot(snapshot,key,version,null,List.of());}
            public void reserveRotationVersions(long key,long revoked){
                var reservations=new TreeMap<String,long[]>();if(group.management!=null)reservations.putAll(group.management.reservations);
                String administrator=Base64.getEncoder().encodeToString(Crypto.ed25519Public(group.administratorSecret));
                var old=reservations.get(administrator);reservations.put(administrator,new long[]{Math.max(key,old==null?0:old[0]),Math.max(revoked,old==null?0:old[1])});
                saveSnapshot(group.state.snapshot(),null,group.keyVersion,reservations,null);
            }
            public void saveRotation(KeyRotationCoordinator.SavedRotation rotation,byte[] key){
                var outgoing=new ArrayList<byte[]>();for(var record:rotation.envelopes())outgoing.add(record.encode());
                saveSnapshot(rotation.management(),key,rotation.keyVersion(),null,outgoing);
            }
            private void saveSnapshot(AdminRecordStore.Snapshot snapshot,byte[] key,long version,Map<String,long[]> numbers,List<byte[]> outgoing){
                run(()->{synchronized(VersionSixStorage.this){
                    if(pending!=null||group.storageBlocked)throw new IllegalStateException("失効の保存中です");
                    try(var candidate=prepare(group,snapshot,null,key,version,numbers,outgoing)){commit(group,candidate,target);settings.run();cleanup(group);}
                }});
            }
            public void stopped(CorePersistenceCoordinator.StopReason reason){synchronized(VersionSixStorage.this){
                group.storageBlocked=true;if(pending!=null){pending.close();pending=null;owner=null;}
            }}
        };
    }
    private static final class WipingOutput extends ByteArrayOutputStream {
        @Override public void close(){Arrays.fill(buf,(byte)0);reset();}
    }
    private interface IO {void run()throws Exception;}
    private static void run(IO action){try{action.run();}catch(Exception e){throw new IllegalStateException("管理状態の保存に失敗しました",e);}}
}
