// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import java.util.Base64;

/**
 * 種類つきの QR の試験で使う道具。
 * <p>
 * Helpers for the kinded QR code tests.
 */
final class KindedQrTestSupport {
    private KindedQrTestSupport() {}
    /**
     * 中身に正しい確かめる値を付けて、指定の種類の文字列にする。
     * <p>
     * Appends a correct checksum to the body and makes a string of the given kind.
     */
    static String url(String kind,byte[] body) {
        return "distributak://"+kind+"#"+Base64.getUrlEncoder().withoutPadding().encodeToString(Crypto.concat(body,Crypto.blake2s128(body)));
    }
    /**
     * 文字列から中身を取り出す（確かめる値を除く）。
     * <p>
     * Extracts the body from the string (without the checksum).
     */
    static byte[] body(String url) {
        byte[] raw=Base64.getUrlDecoder().decode(url.substring(url.indexOf('#')+1));
        return java.util.Arrays.copyOf(raw,raw.length-16);
    }
    /**
     * 中身をそのまま、種類の名前だけを付け替える（確かめる値は正しいまま）。
     * <p>
     * Keeps the body and only changes the kind name (the checksum stays correct).
     */
    static String rekind(String url,String kind) { return url(kind,body(url)); }
    static byte[] filled(int value) { byte[] out=new byte[32];java.util.Arrays.fill(out,(byte)value);return out; }
    static byte[] bytesField(int field,byte[] value) {
        return Crypto.concat(new byte[]{(byte)(field<<3|2),(byte)value.length},value);
    }
    static byte[] varintField(int field,byte... varint) { return Crypto.concat(new byte[]{(byte)(field<<3)},varint); }
}
