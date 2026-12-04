// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import com.google.protobuf.CodedInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;

/**
 * 種類つきの QR の文字列 {@code distributak://<種類>#<base64url>} の共通の包み（04 §5.2）。中身の末尾に、出力を 16 バイトにした BLAKE2s を付ける。
 * 確かめる値は壊れた中身を見つけるためのもので、認証ではない。種類の名前は確かめる値に入らないので、種類ごとの読み取りで項目を必ず確かめる。
 * <p>
 * The shared envelope of the kinded QR code string {@code distributak://<kind>#<base64url>} (04 §5.2). A BLAKE2s with a 16-byte output is appended to the body.
 * The checksum detects a corrupted body and is not authentication. The kind name is not covered by the checksum, so each kind's reader must always check its fields.
 */
final class KindedQr {
    /**
     * 種類。名前・中身と確かめる値を合わせた長さの上限・断るときの文。
     * <p>
     * A kind: its name, the maximum length of the body plus checksum, and the rejection messages.
     */
    record Kind(String name,int maxRaw,String shapeMessage,String checksumMessage) {
        String prefix() { return "distributak://"+name+"#"; }
        /**
         * base64url（= なし）の文字の上限。
         * <p>
         * The maximum number of base64url characters (without =).
         */
        int maxChars() { return (maxRaw*4+2)/3; }
        int maxUrlLength() { return prefix().length()+maxChars(); }
    }
    static final int CHECKSUM=16;
    private KindedQr() {}

    /**
     * 中身に確かめる値を付けて文字列にする。中身は消さない（持ち主が消す）。
     * <p>
     * Appends the checksum to the body and makes the string. The body is not wiped (the owner wipes it).
     */
    static String encode(Kind kind,byte[] body) {
        byte[] raw=Crypto.concat(body,Crypto.blake2s128(body));
        try { return kind.prefix()+Base64.getUrlEncoder().withoutPadding().encodeToString(raw); }
        finally { Crypto.wipe(raw); }
    }

    /**
     * 文字列を確かめて中身を返す。形・正規の base64url・長さが違えば IllegalArgumentException、確かめる値が違えば SecurityException。返した中身は呼び手が消す。
     * <p>
     * Checks the string and returns the body. A wrong shape, non-canonical base64url or wrong length throws IllegalArgumentException, and a wrong checksum throws SecurityException. The caller wipes the returned body.
     */
    static byte[] decode(Kind kind,String url) {
        String prefix=kind.prefix();
        if(url==null || !url.startsWith(prefix) || url.length()>kind.maxUrlLength()) throw new IllegalArgumentException(kind.shapeMessage());
        String encoded=url.substring(prefix.length());
        if(!encoded.matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException("base64url の形が違います");
        byte[] raw=Base64.getUrlDecoder().decode(encoded);
        try {
            if(raw.length<CHECKSUM || raw.length>kind.maxRaw() || !Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(encoded)) throw new IllegalArgumentException("base64url が正規形ではありません");
            byte[] body=Arrays.copyOf(raw,raw.length-CHECKSUM);
            if(!Crypto.equal(Crypto.blake2s128(body),Arrays.copyOfRange(raw,raw.length-CHECKSUM,raw.length))) {
                Crypto.wipe(body);throw new SecurityException(kind.checksumMessage());
            }
            return body;
        } finally { Crypto.wipe(raw); }
    }

    /**
     * 項目 1〜count を 1 回ずつだけ読む。varintMask のビット（1 &lt;&lt; 番号）が立つ項目は uint32、ほかは bytes。知らない・重なった・型の違う・足りない項目は断る。
     * 順と正規の形は、呼び手が組み立て直したバイト列と比べて確かめる。断るときは読んだ配列を全部消す。
     * <p>
     * Reads fields 1 to count exactly once each. Fields whose bit (1 &lt;&lt; number) is set in varintMask are uint32, the others are bytes. Unknown, duplicate, wrongly typed or missing fields are rejected.
     * The caller checks the order and the canonical form by comparing with the re-encoded bytes. On rejection every array read so far is wiped.
     */
    static Fields read(byte[] body,int count,int varintMask,String message) {
        var fields=new Fields(count);
        try {
            var in=CodedInputStream.newInstance(body);int seen=0;
            while(!in.isAtEnd()) {
                int tag=in.readTag(),field=tag>>>3,wire=tag&7;
                boolean varint=(varintMask&(1<<field))!=0;
                if(field<1 || field>count || (seen&(1<<field))!=0 || wire!=(varint ? 0 : 2)) throw new IllegalArgumentException(message);
                seen|=1<<field;
                if(varint) fields.numbers[field]=in.readUInt32(); else fields.bytes[field]=in.readByteArray();
            }
            if(seen!=((1<<(count+1))-2)) throw new IllegalArgumentException(message);
            return fields;
        } catch(IOException e) { fields.wipe();throw new IllegalArgumentException(message,e); }
        catch(RuntimeException e) { fields.wipe();throw e; }
    }

    /**
     * 読んだ項目。番号で引く（0 は使わない）。
     * <p>
     * Fields that were read, indexed by field number (0 is unused).
     */
    static final class Fields {
        final byte[][] bytes;
        final int[] numbers;
        Fields(int count) { bytes=new byte[count+1][];numbers=new int[count+1]; }
        void wipe() { for(byte[] value:bytes) Crypto.wipe(value); }
    }
}
