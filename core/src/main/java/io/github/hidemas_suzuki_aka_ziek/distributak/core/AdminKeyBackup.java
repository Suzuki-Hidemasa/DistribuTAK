// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import com.google.protobuf.CodedOutputStream;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.proto.QrCodeSchema;
import java.io.IOException;

/**
 * 管理者の鍵の控え（{@code distributak://admin-key#...}。04 §5.2・§8.1）。中身は管理者の秘密の鍵 32 バイトとグループ ID 32 バイトで、包まない（答え 30・31）。
 * 秘密を toString に出さない。読み取った控えは使い終わったら close する。
 * <p>
 * The administrator key backup ({@code distributak://admin-key#...}, 04 §5.2, §8.1). It holds the 32-byte administrator secret key and the 32-byte group ID, and is not wrapped (answers 30 and 31).
 * The secret is not shown by toString. Close a backup that was read when it is no longer needed.
 */
public final class AdminKeyBackup implements AutoCloseable {
    private static final int SECRET=QrCodeSchema.AdminKeyBackup.ADMINISTRATOR_SECRET_KEY_FIELD_NUMBER;
    private static final int GROUP=QrCodeSchema.AdminKeyBackup.GROUP_ID_FIELD_NUMBER;
    // 最大: 秘密の鍵(34) + グループ ID(34) + 確かめる値(16) = 84 バイト。
    // Maximum: secret key (34) + group ID (34) + checksum (16) = 84 bytes.
    private static final int MAX_RAW=84;
    static final KindedQr.Kind KIND=new KindedQr.Kind("admin-key",MAX_RAW,"管理者の鍵の控えの形が違います","管理者の鍵の控えの確かめる値が合いません");
    /**
     * 文字列の長さ（種類の前置きを含む）。中身の長さは決まっているので、これが上限でもある。
     * <p>
     * The string length (including the kind prefix). The body has a fixed length, so this is also the maximum.
     */
    public static final int MAX_URL_LENGTH=KIND.maxUrlLength();
    private final byte[] secret;
    private final byte[] group;
    private final byte[] key;
    private boolean closed;

    private AdminKeyBackup(byte[] secret,byte[] group) {
        Crypto.length(secret,32);Crypto.length(group,32);
        this.secret=secret.clone();this.group=group.clone();this.key=Crypto.ed25519Public(secret);
    }

    /**
     * 自分の管理者の鍵の控えを作る。出せるのは、管理者の一覧に BOUND で載り、自分の身元（memberId）に結び付いた鍵だけ。渡した秘密は消さない（持ち主が消す）。
     * <p>
     * Makes a backup of one's own administrator key. Only a key that is listed as BOUND in the administrator list and bound to one's own identity (memberId) can be exported. The given secret is not wiped (the owner wipes it).
     *
     * @param administratorSecret 管理者の秘密の鍵 32 バイト。The 32-byte administrator secret key.
     * @param administrators 手元の最新の管理者の一覧。{@link AdminState#administrators()} が返すものを渡す（古い版を渡すと、外された鍵を出してしまう）。The latest administrator list held locally. Pass what {@link AdminState#administrators()} returns (passing an older version could export a key that was removed).
     * @param memberId 自分の端末の ID（身元の公開鍵の BLAKE2s）。This device's ID (BLAKE2s of the identity public key).
     * @return QR コードに入れる文字列。The string to put in the QR code.
     * @throws IllegalArgumentException 一覧に BOUND で載る自分の鍵でないとき。When the key is not one's own key listed as BOUND.
     */
    public static String export(byte[] administratorSecret,AdminRecords.Record administrators,byte[] memberId) {
        Crypto.length(administratorSecret,32);Crypto.length(memberId,32);
        if(administrators.kind()!=AdminRecords.Kind.ADMINS) throw new IllegalArgumentException("管理者の一覧ではありません");
        byte[] key=Crypto.ed25519Public(administratorSecret);
        var binding=administrators.binding(key);
        if(binding==null || binding.state()!=AdminBinding.State.BOUND || !Crypto.equal(binding.memberId(),memberId))
            throw new IllegalArgumentException("一覧に BOUND で載っている自分の鍵ではありません");
        try(var backup=new AdminKeyBackup(administratorSecret,administrators.group())) {
            byte[] body=backup.body();
            try { return KindedQr.encode(KIND,body); }
            finally { Crypto.wipe(body); }
        }
    }

    private byte[] body() {
        try {
            int size=CodedOutputStream.computeByteArraySize(SECRET,secret)+CodedOutputStream.computeByteArraySize(GROUP,group);
            byte[] body=new byte[size];var out=CodedOutputStream.newInstance(body);
            out.writeByteArray(SECRET,secret);out.writeByteArray(GROUP,group);out.checkNoSpaceLeft();return body;
        } catch(IOException impossible) { throw new IllegalStateException(impossible); }
    }

    /**
     * 文字列を読む。種類・確かめる値・正規の形・長さが合わないものは断る（形は IllegalArgumentException、確かめる値は SecurityException）。
     * 断る文に中身は入れない。途中で読んだ秘密は消す。
     * <p>
     * Reads the string. Anything with a wrong kind, checksum, canonical form or length is rejected (shape: IllegalArgumentException, checksum: SecurityException).
     * The rejection message does not include the content. Secrets read on the way are wiped.
     *
     * @param url 読んだ文字列。The string that was read.
     * @return 読んだ控え。使い終わったら close する。The backup that was read. Close it when done.
     */
    public static AdminKeyBackup decode(String url) {
        byte[] body=KindedQr.decode(KIND,url);
        try {
            var fields=KindedQr.read(body,GROUP,0,"管理者の鍵の控えに未対応か重複した項目があるか、項目が足りません");
            try {
                var backup=new AdminKeyBackup(fields.bytes[SECRET],fields.bytes[GROUP]);
                byte[] canonical=backup.body();
                try {
                    if(!Crypto.equal(body,canonical)) { backup.close();throw new IllegalArgumentException("Protocol Buffers が正規形ではありません"); }
                    return backup;
                } finally { Crypto.wipe(canonical); }
            } finally { fields.wipe(); }
        } finally { Crypto.wipe(body); }
    }

    /**
     * 管理者の秘密の鍵の写し。控えは閉じない。呼び手が使い終わったら消す。パッケージの外（プラグイン）からは呼べない。戻すときは {@link #takeSecret} を使う。
     * <p>
     * A copy of the administrator secret key. The backup is not closed. The caller wipes it when done. It cannot be called from outside the package (the plugin). Use {@link #takeSecret} to restore.
     *
     * @return 秘密の鍵 32 バイト。The 32-byte secret key.
     * @throws IllegalStateException 閉じたあと。After close.
     */
    synchronized byte[] administratorSecret() {
        if(closed) throw new IllegalStateException("管理者の鍵の控えは閉じています");
        return secret.clone();
    }
    /**
     * 秘密の鍵の写しを取り出し、同じ操作の中で控えを閉じる（04 §8.1）。並行に呼んでも、写しを受け取れるのは 1 回だけ。呼び手が使い終わったら消す。
     * <p>
     * Takes a copy of the secret key and closes the backup in the same operation (04 §8.1). Even with concurrent calls, only one call receives the copy. The caller wipes it when done.
     *
     * @return 秘密の鍵 32 バイト。The 32-byte secret key.
     * @throws IllegalStateException 閉じたあと。After close.
     */
    public synchronized byte[] takeSecret() {
        if(closed) throw new IllegalStateException("管理者の鍵の控えは閉じています");
        byte[] copy=secret.clone();
        close();
        return copy;
    }
    /**
     * 管理者の公開鍵（秘密の鍵から作ったもの）。
     * <p>
     * The administrator public key (derived from the secret key).
     *
     * @return 公開鍵 32 バイト。The 32-byte public key.
     */
    public byte[] administratorKey() { return key.clone(); }
    /**
     * 控えに入っていたグループ ID の写し。閉じたあとも読める（秘密ではない）。
     * <p>
     * A copy of the group ID in the backup. It can be read after close (it is not secret).
     *
     * @return グループ ID 32 バイト。The 32-byte group ID.
     */
    public byte[] groupId() { return group.clone(); }
    /**
     * 秘密の鍵を消し、以後 {@link #administratorSecret()} を断る。何度呼んでもよい。公開鍵とグループ ID は残る。
     * <p>
     * Wipes the secret key and refuses {@link #administratorSecret()} afterwards. It may be called more than once. The public key and the group ID remain.
     */
    @Override public synchronized void close() { closed=true;Crypto.wipe(secret); }
    @Override public String toString() { return "Administrator key backup"; }
}
