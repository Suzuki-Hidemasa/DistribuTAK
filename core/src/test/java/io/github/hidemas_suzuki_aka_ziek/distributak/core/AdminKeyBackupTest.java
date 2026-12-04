// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import static io.github.hidemas_suzuki_aka_ziek.distributak.core.KindedQrTestSupport.*;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 管理者の鍵の控え（admin-key）の試験（04 §5.2・§8.1）。秘密の値は固定の公開値だけを使い、失敗の表示に出さない。
 * <p>
 * Tests for the administrator key backup (admin-key) (04 §5.2, §8.1). Only fixed public values are used as secrets, and they are not shown in failure messages.
 */
class AdminKeyBackupTest {
    // 期待する文字列は Python の hashlib.blake2s(digest_size=16) と手で並べた Protocol Buffers で別に作った。秘密の鍵は 0x05 を 32 個並べた公開の試験の値。
    // The expected string was computed independently with Python hashlib.blake2s(digest_size=16) and hand-encoded Protocol Buffers. The secret key is the public test value of 32 bytes of 0x05.
    static final String GOLDEN="distributak://admin-key#CiAFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBRIgBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBARkiFHocVo-OtULMStgDDSv";
    final byte[] group=filled(4);
    final byte[] secret=filled(5);
    final byte[] other=AdminRecordsTest.key(2);
    final byte[] identity=AdminRecordsTest.key(3);
    final byte[] memberId=Crypto.blake2s(Crypto.ed25519Public(identity));

    AdminBinding bound(byte[] key,byte[] person) {
        var proof=AdminControl.keyProof(group,new byte[16],0,person,key);
        return AdminBinding.bound(proof.administratorKey(),proof.memberId(),proof.encode());
    }
    AdminRecords.Record list(AdminBinding... bindings) { return AdminRecords.administrators(group,0,100,List.of(bindings),secret); }
    /**
     * 秘密を表示しないで、2 つの配列が同じことを確かめる。
     * <p>
     * Checks that two arrays are equal without showing the secret.
     */
    static void assertSameSecret(byte[] expected,byte[] actual) { assertTrue(Crypto.equal(expected,actual),"secret differs"); }

    @Test void exportMatchesIndependentValueAndRoundTrips() {
        String url=AdminKeyBackup.export(secret,list(bound(secret,identity)),memberId);
        assertEquals(GOLDEN,url);assertEquals(AdminKeyBackup.MAX_URL_LENGTH,url.length());
        try(var backup=AdminKeyBackup.decode(url)) {
            assertSameSecret(secret,backup.administratorSecret());assertArrayEquals(group,backup.groupId());
            assertArrayEquals(Crypto.ed25519Public(secret),backup.administratorKey());
            assertFalse(backup.toString().contains("BQUF"));
        }
    }
    @Test void onlyOwnBoundKeyCanBeExported() {
        // 一覧にない鍵
        // A key not in the list
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.export(other,list(bound(secret,identity)),memberId));
        // 一覧に UNKNOWN で載る鍵
        // A key listed as UNKNOWN
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.export(secret,list(AdminBinding.unknown(Crypto.ed25519Public(secret))),memberId));
        // 別のメンバーに結び付いた鍵
        // A key bound to another member
        byte[] otherMember=Crypto.blake2s(Crypto.ed25519Public(AdminRecordsTest.key(7)));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.export(secret,list(bound(secret,identity)),otherMember));
        // 管理者の一覧でない記録
        // A record that is not an administrator list
        var revocations=AdminRecords.initialRevocations(group,100,secret);
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.export(secret,revocations,memberId));
        // 長さの違う秘密
        // A secret with the wrong length
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.export(new byte[31],list(bound(secret,identity)),memberId));
        // 渡した秘密は消さない（持ち主が消す）
        // The given secret is not wiped (the owner wipes it)
        assertSameSecret(filled(5),secret);
    }
    @Test void closeWipesTheSecret() {
        var backup=AdminKeyBackup.decode(GOLDEN);
        byte[] copy=backup.administratorSecret();copy[0]=0;assertSameSecret(secret,backup.administratorSecret());
        backup.close();
        assertThrows(IllegalStateException.class,backup::administratorSecret);
        assertArrayEquals(group,backup.groupId());
    }
    @Test void takeSecretReturnsTheSecretOnceAndClosesTheBackup() {
        var backup=AdminKeyBackup.decode(GOLDEN);
        byte[] taken=backup.takeSecret();
        assertSameSecret(secret,taken);
        // 取り出したら閉じる。もう一度取り出すことも、写しを作ることもできない。
        // Taking closes the backup. Neither a second take nor a copy is possible.
        assertThrows(IllegalStateException.class,backup::takeSecret);
        assertThrows(IllegalStateException.class,backup::administratorSecret);
        assertArrayEquals(group,backup.groupId());
        Crypto.wipe(taken);
    }
    @Test void concurrentTakesYieldOnlyOneSecret() throws Exception {
        for(int round=0;round<20;round++) {
            var backup=AdminKeyBackup.decode(GOLDEN);
            var start=new java.util.concurrent.CountDownLatch(1);
            var taken=new java.util.concurrent.atomic.AtomicInteger();
            var refused=new java.util.concurrent.atomic.AtomicInteger();
            var threads=new java.util.ArrayList<Thread>();
            for(int i=0;i<4;i++) {
                var thread=new Thread(()->{
                    try{start.await();Crypto.wipe(backup.takeSecret());taken.incrementAndGet();}
                    catch(IllegalStateException closed){refused.incrementAndGet();}
                    catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
                });
                threads.add(thread);thread.start();
            }
            start.countDown();
            for(var thread:threads){thread.join();}
            assertEquals(1,taken.get());assertEquals(3,refused.get());
        }
    }
    @Test void checksumMismatchIsRejected() {
        assertThrows(SecurityException.class,()->AdminKeyBackup.decode(InvitationUrlGoldenTest.flipChecksum(GOLDEN)));
    }
    @Test void otherKindsAreRejectedEvenWithACorrectChecksum() {
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(rekind(GOLDEN,"peer")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(rekind(GOLDEN,"join")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(rekind(InvitationUrlGoldenTest.IPV4,"admin-key")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(rekind(PeerContactTest.IPV4,"admin-key")));
        assertThrows(IllegalArgumentException.class,()->InvitationUrl.decode(rekind(GOLDEN,"join")));
        assertThrows(IllegalArgumentException.class,()->PeerContact.decode(rekind(GOLDEN,"peer")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(GOLDEN.replace("admin-key#","Admin-Key#")));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(null));
    }
    @Test void nonCanonicalFormsAreRejected() {
        byte[] key=bytesField(1,filled(5));
        byte[] id=bytesField(2,group);
        assertEquals(GOLDEN,url("admin-key",Crypto.concat(key,id)));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(GOLDEN+"="));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(id,key))));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(key,key))));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",key)));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",id)));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(key,varintField(2,(byte)1)))));
        // 長さの上限にかからない、同じ長さの知らない項目
        // An unknown field of the same length, which the length cap does not catch
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(key,bytesField(3,group)))));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(bytesField(1,new byte[31]),id))));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(key,bytesField(2,new byte[31])))));
        // 長さを 2 バイトの varint で書いた正規でない形。1 バイト長くなるので、長さの上限で断られる。
        // A non-canonical length written as a 2-byte varint. It is one byte longer, so the length cap rejects it.
        byte[] overlong=Crypto.concat(new byte[]{10,(byte)0xa0,0},filled(5),id);
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",overlong)));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",new byte[]{10,127})));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",new byte[0])));
    }
    @Test void lengthLimitsAreEnforced() {
        // 中身 68 バイトと確かめる値 16 バイトで 84 バイト、文字は 112 字。
        // 68 body bytes plus a 16-byte checksum make 84 bytes, 112 characters.
        assertEquals("distributak://admin-key#".length()+112,AdminKeyBackup.MAX_URL_LENGTH);
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode(url("admin-key",Crypto.concat(body(GOLDEN),new byte[1]))));
        assertThrows(IllegalArgumentException.class,()->AdminKeyBackup.decode("distributak://admin-key#"+"A".repeat(113)));
    }
}
