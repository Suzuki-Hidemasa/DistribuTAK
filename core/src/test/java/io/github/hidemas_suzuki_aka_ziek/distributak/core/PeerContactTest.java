// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import static io.github.hidemas_suzuki_aka_ziek.distributak.core.KindedQrTestSupport.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * メンバーを探す QR（peer）の試験（04 §5.2）。
 * <p>
 * Tests for the peer discovery QR code (04 §5.2).
 */
class PeerContactTest {
    // 期待する文字列は Python の hashlib.blake2s(digest_size=16) と手で並べた Protocol Buffers で別に作った。値は固定の公開値。
    // The expected strings were computed independently with Python hashlib.blake2s(digest_size=16) and hand-encoded Protocol Buffers. The values are fixed public values.
    static final String IPV4="distributak://peer#CgTAAAIBENCGAxogAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEiIAYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGKiAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBFblakDnVVhGto78WP_IxrA";
    static final String IPV6="distributak://peer#ChAgAQ24AAAAAAAAAAAAAAABENCGAxogAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEiIAYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGKiAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBHUkG8pIn_c50EY4zdrvORo";
    static PeerContact contact(byte[] address,int port) { return new PeerContact(address,port,filled(1),filled(6),filled(4)); }
    static final byte[] portField=varintField(2,(byte)0xd0,(byte)0x86,(byte)0x03); // 50000

    @Test void encodeMatchesIndependentValues() {
        assertEquals(IPV4,contact(InvitationUrlGoldenTest.V4,50000).encode());
        assertEquals(IPV6,contact(InvitationUrlGoldenTest.V6,50000).encode());
    }
    @Test void roundTripIpv4AndIpv6() {
        for(byte[] address:new byte[][]{InvitationUrlGoldenTest.V4,InvitationUrlGoldenTest.V6}) {
            for(int port:new int[]{1,127,128,65535}) {
                var decoded=PeerContact.decode(contact(address,port).encode());
                assertArrayEquals(address,decoded.address());assertEquals(port,decoded.udpPort());
                assertArrayEquals(filled(1),decoded.handshakePublicKey());assertArrayEquals(filled(6),decoded.identityPublicKey());
                assertArrayEquals(filled(4),decoded.groupId());
            }
        }
    }
    @Test void valuesAreDefensivelyCopied() {
        byte[] address=InvitationUrlGoldenTest.V4.clone();
        byte[] handshake=filled(1);
        var value=new PeerContact(address,1,handshake,filled(6),filled(4));
        address[0]=0;handshake[0]=0;value.address()[1]=9;value.handshakePublicKey()[1]=9;
        assertArrayEquals(InvitationUrlGoldenTest.V4,value.address());assertArrayEquals(filled(1),value.handshakePublicKey());
    }
    @Test void constructorRejectsWrongShapes() {
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[5],1,filled(1),filled(6),filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(null,1,filled(1),filled(6),filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[4],0,filled(1),filled(6),filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[4],65536,filled(1),filled(6),filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[4],1,new byte[31],filled(6),filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[4],1,filled(1),new byte[33],filled(4)));
        assertThrows(IllegalArgumentException.class,()->new PeerContact(new byte[4],1,filled(1),filled(6),new byte[31]));
    }
    @Test void checksumMismatchIsRejected() {
        assertThrows(SecurityException.class,()->PeerContact.decode(InvitationUrlGoldenTest.flipChecksum(IPV4)));
        assertThrows(SecurityException.class,()->PeerContact.decode(InvitationUrlGoldenTest.flipChecksum(IPV6)));
    }
    @Test void otherKindsAreRejectedEvenWithACorrectChecksum() {
        // 確かめる値は中身だけにかかるので、種類の名前を付け替えた正しい中身も断る。
        // The checksum covers only the body, so a correct body with a swapped kind name is also rejected.
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(rekind(IPV4,"join")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(rekind(IPV4,"admin-key")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(rekind(InvitationUrlGoldenTest.IPV4,"peer")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(rekind(AdminKeyBackupTest.GOLDEN,"peer")));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(rekind(IPV4,"join")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(rekind(IPV4,"admin-key")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(IPV4.replace("peer#","peer/x#")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(null));
    }
    @Test void nonCanonicalFormsAreRejected() {
        byte[] address=bytesField(1,InvitationUrlGoldenTest.V4);
        byte[] handshake=bytesField(3,filled(1));
        byte[] identity=bytesField(4,filled(6));
        byte[] group=bytesField(5,filled(4));
        assertEquals(IPV4,url("peer",Crypto.concat(address,portField,handshake,identity,group)));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(IPV4+"="));
        // 項目の順の入れ替え
        // Fields out of order
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(portField,address,handshake,identity,group))));
        // 長すぎる varint
        // Overlong varint
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,varintField(2,(byte)0xd0,(byte)0x86,(byte)0x83,(byte)0x00),handshake,identity,group))));
        // 重なった項目・知らない項目・足りない項目
        // Duplicate, unknown and missing fields
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,portField,handshake,identity,group,group))));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,portField,handshake,identity,group,bytesField(6,new byte[1])))));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,portField,handshake,identity))));
        // 型の違い
        // Wrong wire type
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,bytesField(2,new byte[]{1}),handshake,identity,group))));
        // 長さの違う鍵・番地
        // Keys and addresses with wrong lengths
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,portField,bytesField(3,new byte[31]),identity,group))));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(bytesField(1,new byte[5]),portField,handshake,identity,group))));
        // 口の番号 0
        // Port number 0
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(address,varintField(2,(byte)0),handshake,identity,group))));
        // 壊れた Protocol Buffers と空
        // Broken Protocol Buffers and empty body
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",new byte[]{10,127})));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",new byte[0])));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode("distributak://peer#"));
    }
    /**
     * 最後の文字の余りのビットが 0 でないものは、確かめる値より先に正規でない形として断る（IPv4 は 'A'→'B'、IPv6 は 'o'→'p'）。
     * <p>
     * A last character with non-zero spare bits is rejected as non-canonical before the checksum (IPv4: 'A' to 'B', IPv6: 'o' to 'p').
     */
    @Test void lastCharacterWithNonZeroSpareBitsIsRejected() {
        for(String url:new String[]{IPV4,IPV6}) {
            String encoded=url.substring(url.indexOf('#')+1);
            assertNotEquals(0,encoded.length()%4);
            String spare=url.substring(0,url.length()-1)+(char)(url.charAt(url.length()-1)+1);
            var error=assertThrows(IllegalArgumentException.class,()->PeerContact.decode(spare));
            assertEquals("base64url が正規形ではありません",error.getMessage());
        }
    }
    @Test void lengthLimitsAreEnforced() {
        // 最大は IPv6 で 140 バイト（中身 124 と確かめる値 16）、文字は 187 字。
        // The maximum is 140 bytes with IPv6 (124 body bytes plus 16 checksum bytes), 187 characters.
        byte[] max=body(IPV6);assertEquals(124,max.length); // 口 50000 も 65535 も 3 バイトの varint / Ports 50000 and 65535 are both 3-byte varints
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",Crypto.concat(max,new byte[1]))));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode("distributak://peer#"+"A".repeat(188)));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(url("peer",new byte[125])));
        assertTrue(PeerContact.MAX_URL_LENGTH>=IPV6.length());assertEquals("distributak://peer#".length()+187,PeerContact.MAX_URL_LENGTH);
    }
}
