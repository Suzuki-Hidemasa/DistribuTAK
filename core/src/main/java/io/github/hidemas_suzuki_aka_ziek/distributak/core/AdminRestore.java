// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtKeys;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Objects;

/**
 * 管理者の鍵の控えから戻す入口（案 A の段階 1。04 §8.1・§4.5。2026-12-04 の利用者の決定）。
 * 戻した鍵で管理者の一覧に 1 回だけ署名し、その版 N+1 で、戻し先の端末で新しく作った管理者の鍵を戻し先の身元に BOUND で足すだけにする。
 * 戻した鍵とほかの鍵の対応は N と同じバイト列のまま残す。戻した鍵を外すのは段階 2 で、新しい鍵が既存の「管理者を外す」手順
 * （{@link GroupAdministration#prepareRemoval}）で N+2 を出す。
 * 戻した鍵は常用の管理者の秘密にしない（{@link GroupAdministration} に入れない）。N+1 と外側の記録を作り終えたら、戻した秘密をすぐ消す。
 * 状態も保存も変えない。呼び手は、新しい鍵の秘密を保存してから N+1 を受け入れて出し、すぐ段階 2 に入る。
 * <p>
 * The entry that restores from an administrator key backup (stage 1 of option A, 04 §8.1, §4.5, the user's decision of 2026-12-04).
 * It signs the administrator list once with the restored key, and that version N+1 only adds a new administrator key, made on the restoring device, as BOUND to the restoring device's identity.
 * The bindings of the restored key and of the other keys stay as the same bytes as in N. The restored key is removed in stage 2, where the new key publishes N+2 with the existing
 * "remove an administrator" procedure ({@link GroupAdministration#prepareRemoval}).
 * The restored key is not used as a regular administrator secret (it is not put in {@link GroupAdministration}). The restored secret is wiped as soon as N+1 and the outer records are made.
 * Neither state nor storage is changed. The caller saves the new key's secret before accepting and publishing N+1, and then enters stage 2 at once.
 */
public final class AdminRestore {
    private AdminRestore() {}

    /**
     * 作った版と、それを出すための記録。新しい管理者の鍵の秘密を持つので、使い終わったら close する。秘密を toString に出さない。
     * <p>
     * The version that was made and the records to publish it. It holds the new administrator key's secret, so close it when done. The secret is not shown by toString.
     */
    public static final class Result implements AutoCloseable {
        private final AdminRecords.Record administrators;
        private final ManagedDhtRecord latest;
        private final ManagedDhtRecord history;
        private final byte[] secret;
        private boolean closed;
        private Result(AdminRecords.Record administrators,ManagedDhtRecord latest,ManagedDhtRecord history,byte[] secret) {
            this.administrators=administrators;this.latest=latest;this.history=history;this.secret=secret;
        }
        /**
         * 版 N+1 の管理者の一覧（戻した鍵が署名したもの）。
         * <p>
         * The administrator list of version N+1 (signed by the restored key).
         *
         * @return 一覧。The list.
         */
        public AdminRecords.Record administrators() { return administrators; }
        /**
         * 管理用 DHT の種類 2（最新の管理者の一覧）の記録。外側も戻した鍵が署名し、版 N を名指す（04 §4.5）。期限は署名から 24 時間で、秘密を消したあとは作り直せない。
         * <p>
         * The managed DHT record of kind 2 (latest administrator list). The restored key also signs the outer layer, which names version N (04 §4.5). It expires 24 hours after signing and cannot be remade once the secret is wiped.
         *
         * @return 記録。The record.
         */
        public ManagedDhtRecord latestRecord() { return latest; }
        /**
         * 管理用 DHT の種類 5（管理者の一覧の履歴）の記録。{@link #latestRecord()} と同じ決まりで作る。
         * <p>
         * The managed DHT record of kind 5 (administrator list history), made under the same rules as {@link #latestRecord()}.
         *
         * @return 記録。The record.
         */
        public ManagedDhtRecord historyRecord() { return history; }
        /**
         * 新しい管理者の鍵の秘密の写し。呼び手が使い終わったら消す。
         * <p>
         * A copy of the new administrator key's secret. The caller wipes it when done.
         *
         * @return 秘密の鍵 32 バイト。The 32-byte secret key.
         * @throws IllegalStateException 閉じたあと。After close.
         */
        public synchronized byte[] newAdministratorSecret() {
            if(closed) throw new IllegalStateException("戻した結果は閉じています");
            return secret.clone();
        }
        /**
         * 新しい管理者の鍵の秘密を消す。何度呼んでもよい。
         * <p>
         * Wipes the new administrator key's secret. It may be called more than once.
         */
        @Override public synchronized void close() { closed=true;Crypto.wipe(secret); }
        @Override public String toString() { return "Administrator restore result"; }
    }

    /**
     * 控えと手元の最新の管理者の一覧から、版 N+1 を 1 回だけ作る。最初に控えから秘密を取り出して控えを閉じる（{@link AdminKeyBackup#takeSecret}）ので、
     * 成功しても失敗しても控えは閉じ、同じ控えを並行に渡しても秘密を使えるのは 1 回だけ。署名の時刻は state の時計から取る。
     * 戻せるのは次のときだけ。控えと同じ group_id。手元の端末がメンバー（証明書が今の管理者の署名で有効、期限内、失効していない、身元の秘密と合う）。
     * 読んだ鍵が手元の最新の一覧に BOUND で載る。戻し先の身元がその鍵の BOUND 先と違い、戻し先がまだ BOUND の管理者でない。
     * 断る文に秘密は入れない。
     * <p>
     * Makes version N+1 once from the backup and the latest administrator list held locally. It first takes the secret from the backup and closes it ({@link AdminKeyBackup#takeSecret}),
     * so the backup is closed whether this succeeds or fails, and even when the same backup is passed concurrently the secret is used only once. Signing times come from the state's clock.
     * Restoring is allowed only when: the group_id equals the backup's; the local device is a member (its certificate is valid under a current administrator's signature, not expired, not revoked, and matches the identity secret);
     * the key that was read is listed as BOUND in the latest local list; and the restoring identity differs from the key's BOUND member and is not already a BOUND administrator.
     * Rejection messages contain no secret.
     *
     * @param backup 読んだ控え。ここで閉じる。The backup that was read. It is closed here.
     * @param state 手元の管理状態。最新の一覧を {@link AdminState#administrators()} から読み、時刻もその時計から取る。The local administration state. The latest list is read from {@link AdminState#administrators()}, and the time comes from its clock.
     * @param certificate 手元の端末の証明書。The local device's certificate.
     * @param identitySecret 手元の端末の身元の秘密の鍵。消さない（持ち主が消す）。The local device's identity secret key. It is not wiped (the owner wipes it).
     * @param random 新しい管理者の鍵と要求の番号を作る乱数。The random source for the new administrator key and the request ID.
     * @return 作った版と記録。使い終わったら close する。The version and records that were made. Close it when done.
     * @throws SecurityException 戻せる条件に合わないとき。When the restore conditions are not met.
     * @throws IllegalStateException 控えがもう閉じているとき。When the backup is already closed.
     */
    public static Result prepare(AdminKeyBackup backup,AdminState state,AdminRecords.Record certificate,byte[] identitySecret,SecureRandom random) {
        byte[] restored=Objects.requireNonNull(backup).takeSecret();
        byte[] fresh=null;
        try {
            Objects.requireNonNull(state);Objects.requireNonNull(certificate);Objects.requireNonNull(random);
            Crypto.length(identitySecret,32);
            var latest=state.administrators();
            byte[] group=latest.group();
            if(!Crypto.equal(backup.groupId(),group)) throw new SecurityException("管理者の鍵の控えのグループが違います");
            byte[] identity=Crypto.ed25519Public(identitySecret);
            if(certificate.kind()!=AdminRecords.Kind.CERTIFICATE||!Crypto.equal(certificate.group(),group)||!Crypto.equal(certificate.field(0),identity))
                throw new SecurityException("この端末の証明書ではありません");
            state.verifyCertificate(certificate,certificate.field(1));
            byte[] member=Crypto.blake2s(identity);
            byte[] restoredKey=Crypto.ed25519Public(restored);
            var binding=latest.binding(restoredKey);
            if(binding==null||binding.state()!=AdminBinding.State.BOUND) throw new SecurityException("控えの鍵は今の管理者の一覧に BOUND で載っていません");
            if(Crypto.equal(binding.memberId(),member)) throw new SecurityException("控えの鍵はこの端末に結び付いています");
            // 戻した鍵とほかの鍵の対応は N のまま残し、新しい鍵を 1 つ足すだけにする。
            // Keep the bindings of the restored key and the other keys as in N, and only add one new key.
            var bindings=new ArrayList<AdminBinding>();
            for(var other:latest.bindings()) {
                if(other.state()==AdminBinding.State.BOUND&&Crypto.equal(other.memberId(),member)) throw new SecurityException("この端末はすでに管理者です");
                bindings.add(other);
            }
            fresh=new byte[32];random.nextBytes(fresh);
            byte[] request=new byte[16];random.nextBytes(request);
            var proof=AdminControl.keyProof(group,request,latest.version(),identitySecret,fresh);
            bindings.add(AdminBinding.bound(proof.administratorKey(),member,proof.encode()));
            long now=state.millis();
            var next=AdminRecords.administrators(group,Math.addExact(latest.version(),1),now,bindings,restored);
            if(!state.continuesChain(next)) throw new SecurityException("戻した版が手元の鎖につながりません");
            byte[] digest=Crypto.blake2s(latest.signedBytes());
            var latestRecord=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,group,restored,next,0,latest.version(),digest,now,null);
            var historyRecord=ManagedDhtRecord.issue(DhtKeys.ADMIN_HISTORY,group,restored,next,0,latest.version(),digest,now,null);
            var result=new Result(next,latestRecord,historyRecord,fresh);
            fresh=null;
            return result;
        } finally {
            Crypto.wipe(restored);Crypto.wipe(fresh);
        }
    }
}
