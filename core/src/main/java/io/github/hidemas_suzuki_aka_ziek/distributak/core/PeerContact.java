// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import com.google.protobuf.CodedOutputStream;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.proto.QrCodeSchema;
import java.io.IOException;

/**
 * メンバーを探す QR（{@code distributak://peer#...}。04 §5.2）。中身は番地・UDP の口・握手の鍵・身元の公開鍵・グループ ID で、秘密はない。
 * 署名はないので、読んだ値は手がかりとして使い、相手は握手と証明書で確かめる。
 * <p>
 * The peer discovery QR code ({@code distributak://peer#...}, 04 §5.2). It holds the address, UDP port, handshake key, identity public key and group ID, and no secret.
 * It is not signed, so the values read are used only as a hint, and the peer is verified by the handshake and the certificate.
 */
public final class PeerContact {
    private static final int ADDRESS=QrCodeSchema.PeerContact.ADDRESS_FIELD_NUMBER;
    private static final int PORT=QrCodeSchema.PeerContact.UDP_PORT_FIELD_NUMBER;
    private static final int HANDSHAKE=QrCodeSchema.PeerContact.HANDSHAKE_PUBLIC_KEY_FIELD_NUMBER;
    private static final int IDENTITY=QrCodeSchema.PeerContact.IDENTITY_PUBLIC_KEY_FIELD_NUMBER;
    private static final int GROUP=QrCodeSchema.PeerContact.GROUP_ID_FIELD_NUMBER;
    // 最大: IPv6(18) + 口(4) + 32 バイトの値 3 個(102) + 確かめる値(16) = 140 バイト。
    // Maximum: IPv6 (18) + port (4) + three 32-byte values (102) + checksum (16) = 140 bytes.
    private static final int MAX_RAW=140;
    static final KindedQr.Kind KIND=new KindedQr.Kind("peer",MAX_RAW,"メンバーの QR コードの形が違います","メンバーの QR コードの確かめる値が合いません");
    /**
     * 文字列の長さの上限（種類の前置きを含む）。
     * <p>
     * The maximum string length (including the kind prefix).
     */
    public static final int MAX_URL_LENGTH=KIND.maxUrlLength();
    private final byte[] address,handshake,identity,group;
    private final int port;

    /**
     * 値を確かめて写しを持つ。番地は IPv4 の 4 バイトか IPv6 の 16 バイト、口は 1〜65535、鍵とグループ ID は 32 バイト。
     * <p>
     * Checks the values and keeps copies. The address is IPv4 (4 bytes) or IPv6 (16 bytes), the port is 1 to 65535, and the keys and group ID are 32 bytes.
     *
     * @param address 番地。The address.
     * @param port UDP の口。The UDP port.
     * @param handshake 握手の鍵（X25519）の公開鍵。The handshake (X25519) public key.
     * @param identity 身元の公開鍵（Ed25519）。The identity (Ed25519) public key.
     * @param group グループ ID。The group ID.
     */
    public PeerContact(byte[] address,int port,byte[] handshake,byte[] identity,byte[] group) {
        if(address==null || (address.length!=4 && address.length!=16)) throw new IllegalArgumentException("IP 番地の長さが違います");
        if(port<1 || port>65535) throw new IllegalArgumentException("UDP の番号が範囲外です");
        Crypto.length(handshake,32);Crypto.length(identity,32);Crypto.length(group,32);
        this.address=address.clone();this.port=port;this.handshake=handshake.clone();this.identity=identity.clone();this.group=group.clone();
    }
    public byte[] address() { return address.clone(); }
    public int udpPort() { return port; }
    public byte[] handshakePublicKey() { return handshake.clone(); }
    public byte[] identityPublicKey() { return identity.clone(); }
    public byte[] groupId() { return group.clone(); }

    private byte[] body() {
        try {
            int size=CodedOutputStream.computeByteArraySize(ADDRESS,address)+CodedOutputStream.computeUInt32Size(PORT,port)
                +CodedOutputStream.computeByteArraySize(HANDSHAKE,handshake)+CodedOutputStream.computeByteArraySize(IDENTITY,identity)+CodedOutputStream.computeByteArraySize(GROUP,group);
            byte[] body=new byte[size];var out=CodedOutputStream.newInstance(body);
            out.writeByteArray(ADDRESS,address);out.writeUInt32(PORT,port);out.writeByteArray(HANDSHAKE,handshake);
            out.writeByteArray(IDENTITY,identity);out.writeByteArray(GROUP,group);out.checkNoSpaceLeft();return body;
        } catch(IOException impossible) { throw new IllegalStateException(impossible); }
    }
    /**
     * {@code distributak://peer#...} の文字列にする。
     * <p>
     * Makes the {@code distributak://peer#...} string.
     *
     * @return QR コードに入れる文字列。The string to put in the QR code.
     */
    public String encode() { return KindedQr.encode(KIND,body()); }

    /**
     * 文字列を読む。種類・確かめる値・正規の形・長さが合わないものは断る（形は IllegalArgumentException、確かめる値は SecurityException）。
     * <p>
     * Reads the string. Anything with a wrong kind, checksum, canonical form or length is rejected (shape: IllegalArgumentException, checksum: SecurityException).
     *
     * @param url 読んだ文字列。The string that was read.
     * @return 読んだ値。The values read.
     */
    public static PeerContact decode(String url) {
        byte[] body=KindedQr.decode(KIND,url);
        var fields=KindedQr.read(body,GROUP,1<<PORT,"メンバーの QR コードに未対応か重複した項目があるか、項目が足りません");
        try {
            var contact=new PeerContact(fields.bytes[ADDRESS],fields.numbers[PORT],fields.bytes[HANDSHAKE],fields.bytes[IDENTITY],fields.bytes[GROUP]);
            if(!Crypto.equal(body,contact.body())) throw new IllegalArgumentException("Protocol Buffers が正規形ではありません");
            return contact;
        } finally { fields.wipe(); }
    }
    @Override public String toString() { return "Peer contact"; }
}
