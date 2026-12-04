// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 招待（join）の URL が、種類つきの QR の共通化の前とバイト単位で同じことを確かめる回帰の試験。
 * <p>
 * Regression test that the invitation (join) URL stays byte-for-byte the same as before the kinded QR code was shared.
 */
class InvitationUrlGoldenTest {
    // 期待する文字列は Python の hashlib.blake2s(digest_size=16) と手で並べた Protocol Buffers で別に作った。値は固定の公開値。
    // The expected strings were computed independently with Python hashlib.blake2s(digest_size=16) and hand-encoded Protocol Buffers. The values are fixed public values.
    static final String IPV4="distributak://join#CgTAAAIBENCGAxogAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEiIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICKiADAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAzIgBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBATUNG41pXvhgxgYXo8Ypbqz";
    static final String IPV6="distributak://join#ChAgAQ24AAAAAAAAAAAAAAABENCGAxogAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEiIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICKiADAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAzIgBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBASwqQidKZrnYfTr-Oksz47w";
    static final byte[] V4={(byte)192,0,2,1};
    static final byte[] V6=CryptoTest.hex("20010db8000000000000000000000001");
    static byte[] filled(int value){byte[] out=new byte[32];java.util.Arrays.fill(out,(byte)value);return out;}
    static Invitation invitation(byte[] address){return new Invitation(address,50000,filled(1),filled(2),filled(3),filled(4));}
    /**
     * 確かめる値の途中の 1 文字を変える（最後の文字は余りのビットがあるので避ける）。
     * <p>
     * Changes one character in the middle of the checksum (the last character is avoided because it has spare bits).
     */
    static String flipChecksum(String url){int at=url.length()-5;char c=url.charAt(at);return url.substring(0,at)+(c=='A'?'B':'A')+url.substring(at+1);}

    @Test void encodeIsUnchanged() {
        try(var v4=invitation(V4);var v6=invitation(V6)) {
            assertEquals(IPV4,InvitationUrl.encode(v4));assertEquals(235,IPV4.length());
            assertEquals(IPV6,InvitationUrl.encode(v6));assertEquals(251,IPV6.length());
        }
    }
    @Test void decodeIsUnchanged() {
        for(String url:new String[]{IPV4,IPV6}) {
            try(var decoded=InvitationUrl.decode(url)) {
                assertArrayEquals(IPV4.equals(url)?V4:V6,decoded.adminAddress());assertEquals(50000,decoded.udpPort());
                assertArrayEquals(filled(1),decoded.handshakePublicKey());assertArrayEquals(filled(2),decoded.adminPublicKey());
                assertArrayEquals(filled(3),decoded.totpSecret());assertArrayEquals(filled(4),decoded.groupId());
            }
        }
    }
    @Test void rejectionTypesAreUnchanged() {
        // 形の違いは IllegalArgumentException、確かめる値の違いは SecurityException のまま。
        // Shape errors stay IllegalArgumentException and checksum errors stay SecurityException.
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(null));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(IPV4.replace("join#","peer#")));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(IPV4.replace("join#","admin-key#")));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(IPV4+"="));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode("distributak://join#"+"A".repeat(233)));
        assertThrows(SecurityException.class,()->InvitationUrl.decode(flipChecksum(IPV4)));
        assertThrows(SecurityException.class,()->InvitationUrl.decode(flipChecksum(IPV6)));
    }
    /**
     * 断るときの文と、確かめる順（前置きと長さ → 文字 → 確かめる値）が共通化の前と同じこと。
     * <p>
     * The rejection messages and the check order (prefix and length, then characters, then checksum) are the same as before the sharing.
     */
    @Test void rejectionMessagesAndOrderAreUnchanged() {
        String shape="招待 URL の形が違います";
        String chars="base64url の形が違います";
        String checksum="招待の checksum が合いません";
        assertEquals(shape,assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(null)).getMessage());
        assertEquals(shape,assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(IPV4.replace("join#","peer#"))).getMessage());
        // 長すぎて文字も違うときは、長さを先に断る。
        // When the string is too long and also has bad characters, the length is rejected first.
        assertEquals(shape,assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode("distributak://join#"+"!".repeat(233))).getMessage());
        assertEquals(chars,assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(IPV4+"=")).getMessage());
        // 招待の文字列は長さが 4 の倍数で余りのビットがないので、正規でない形は「=」を付けた形だけを見る（上の文字の検査で断る）。
        // The invitation strings have a length that is a multiple of 4 and no spare bits, so the only non-canonical form checked is the one with "=" (rejected by the character check above).
        assertEquals(0,(IPV4.length()-"distributak://join#".length())%4);
        // 確かめる値の 16 バイトに足りない短さは、確かめる値より先に断る。
        // A body shorter than the 16-byte checksum is rejected before the checksum.
        assertEquals("base64url が正規形ではありません",assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode("distributak://join#AAAA")).getMessage());
        assertEquals(checksum,assertThrows(SecurityException.class,()->InvitationUrl.decode(flipChecksum(IPV4))).getMessage());
    }
}
