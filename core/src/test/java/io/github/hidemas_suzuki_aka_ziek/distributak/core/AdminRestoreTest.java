// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.AdminStateTrust;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtKeys;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecord;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerdict;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerifier;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 管理者の鍵の控えから戻す入口（案 A の段階 1。04 §8.1・§4.5）の試験。秘密は固定の公開の試験の値だけを使い、失敗の表示に出さない。
 * <p>
 * Tests for the entry that restores from an administrator key backup (stage 1 of option A, 04 §8.1, §4.5). Only fixed public test values are used as secrets, and they are not shown in failure messages.
 */
class AdminRestoreTest {
    static final long NOW=1_700_000_000_000L;
    final Clock clock=Clock.fixed(Instant.ofEpochMilli(NOW),ZoneOffset.UTC);
    final byte[] group=AdminRecordsTest.key(40);
    // 管理者 A（なくした端末）と管理者 C の鍵、端末 A・B・C・D の身元と握手の鍵。
    // Administrator keys of A (the lost device) and C, and the identity and handshake keys of devices A, B, C and D.
    final byte[] adminA=AdminRecordsTest.key(41);
    final byte[] adminC=AdminRecordsTest.key(42);
    final byte[] identityA=AdminRecordsTest.key(43);
    final byte[] identityB=AdminRecordsTest.key(44);
    final byte[] identityC=AdminRecordsTest.key(45);
    final byte[] handshakeB=AdminRecordsTest.key(46);
    final byte[] identityD=AdminRecordsTest.key(47);
    final byte[] handshakeD=AdminRecordsTest.key(48);
    final byte[] memberA=member(identityA);
    final byte[] memberB=member(identityB);
    final byte[] memberD=member(identityD);

    static byte[] member(byte[] identitySecret) { return Crypto.blake2s(Crypto.ed25519Public(identitySecret)); }
    AdminBinding bound(byte[] key,byte[] identity) {
        var proof=AdminControl.keyProof(group,new byte[16],0,identity,key);
        return AdminBinding.bound(proof.administratorKey(),proof.memberId(),proof.encode());
    }
    /**
     * 版 0 の一覧と最初の失効の一覧を持つ端末の状態。どちらも signer が署名する。
     * <p>
     * The state of a device holding the version-0 list and the initial revocation list. The signer signs both.
     */
    AdminState device(List<AdminBinding> bindings,byte[] signer) {
        var first=AdminRecords.administrators(group,0,NOW-2000,bindings,signer);
        var state=new AdminState(group,Crypto.ed25519Public(signer),clock,new InMemoryAdminRecordStore());
        state.bootstrap(first,AdminRecords.signAnchor(first,signer));
        state.acceptRevocations(AdminRecords.initialRevocations(group,NOW-2000,signer));
        return state;
    }
    AdminState device(List<AdminBinding> bindings) { return device(bindings,adminC); }
    /**
     * A がただ 1 人の管理者の端末。
     * <p>
     * A device where A is the only administrator.
     */
    AdminState soleDevice() { return device(List.of(bound(adminA,identityA)),adminA); }
    List<AdminBinding> twoAdmins() { return List.of(bound(adminA,identityA),bound(adminC,identityC)); }
    AdminRecords.Record certificate(byte[] identity,byte[] handshake,byte[] signer,long issuedAt) {
        byte[] pub=Crypto.x25519Public(handshake);
        return AdminRecords.certificate(group,Crypto.ed25519Public(identity),pub,SignaturePurpose.identityProof(identity,group,pub),issuedAt,signer);
    }
    AdminRecords.Record certificate(byte[] identity,byte[] handshake,byte[] signer) { return certificate(identity,handshake,signer,NOW-1000); }
    String exportA(AdminState state) { return AdminKeyBackup.export(adminA,state.administrators(),memberA); }
    AdminKeyBackup backupOfA(AdminState state) { return AdminKeyBackup.decode(exportA(state)); }
    AdminRestore.Result restore(AdminState state,AdminKeyBackup backup,byte[] identity,byte[] handshake) {
        return AdminRestore.prepare(backup,state,certificate(identity,handshake,adminA),identity,new SecureRandom());
    }
    AdminRestore.Result restoreOnB(AdminState state,AdminKeyBackup backup) { return restore(state,backup,identityB,handshakeB); }
    static void assertSameSecret(byte[] expected,byte[] actual) { assertTrue(Crypto.equal(expected,actual),"secret differs"); }
    static ManagedVerdict.Status status(ManagedVerdict verdict) { return verdict.status(); }

    // ---- 段階 1 の形 / the shape of stage 1 ----
    @Test void restoreBuildsOneVersionThatOnlyAddsTheNewKey() {
        var state=device(twoAdmins());
        var backup=backupOfA(state);
        var before=state.administrators();
        try(var result=restoreOnB(state,backup)) {
            var list=result.administrators();
            assertEquals(1,list.version());
            assertEquals(NOW,list.signedAt());
            assertArrayEquals(Crypto.ed25519Public(adminA),list.signer());
            // 戻した鍵 A と C の対応は、N と同じバイト列のまま残る。
            // The bindings of the restored key A and of C stay as the same bytes as in N.
            for(byte[] kept:List.of(adminA,adminC))
                assertArrayEquals(before.binding(Crypto.ed25519Public(kept)).encode(),list.binding(Crypto.ed25519Public(kept)).encode());
            byte[] newKey=Crypto.ed25519Public(result.newAdministratorSecret());
            var added=list.binding(newKey);
            assertEquals(AdminBinding.State.BOUND,added.state());assertArrayEquals(memberB,added.memberId());
            assertEquals(3,list.entries().size());
            assertTrue(state.continuesChain(list));
            // 外側の記録（種類 2・5）は、戻した鍵が N を名指して署名する。
            // The outer records (kinds 2 and 5) are signed by the restored key and name version N.
            for(var record:List.of(result.latestRecord(),result.historyRecord())) {
                assertArrayEquals(Crypto.ed25519Public(adminA),record.signer());
                assertEquals(0,record.adminVersion());
                assertEquals(NOW,record.signedAt());
                assertArrayEquals(list.encode(),record.inner().encode());
            }
            assertEquals(DhtKeys.LATEST_ADMINS,result.latestRecord().kind());
            assertEquals(DhtKeys.ADMIN_HISTORY,result.historyRecord().kind());
            assertFalse(result.toString().contains("="));
        }
        // 作り終えたら戻した秘密を消す（控えは閉じる）。
        // The restored secret is wiped once done (the backup is closed).
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void otherDevicesAcceptTheRestoredVersionAndTheNewKeyCanSignTheNext() {
        var b=device(twoAdmins());
        var c=device(twoAdmins());
        try(var result=restoreOnB(b,backupOfA(b))) {
            assertTrue(c.acceptAdministrators(result.administrators(),v->fail()));
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
            assertEquals(1,c.administrators().version());
            var next=AdminRecords.administrators(group,2,NOW,c.administrators().bindings(),result.newAdministratorSecret());
            assertTrue(c.acceptAdministrators(next,v->fail()));
        }
    }
    /**
     * 段階 1 では戻した鍵は外れないので、戻した鍵が署名した証明書は N+1 でも通る（案 (b) の問題が起きない）。
     * <p>
     * Stage 1 does not remove the restored key, so certificates signed by it still pass at N+1 (the problem of option (b) does not occur).
     */
    @Test void certificatesSignedByTheRestoredKeyStillPassAtTheRestoredVersion() {
        var b=soleDevice();
        var d=soleDevice();
        var memberCertificate=certificate(identityD,handshakeD,adminA);
        var own=certificate(identityB,handshakeB,adminA);
        try(var result=restoreOnB(b,backupOfA(b))) {
            assertTrue(d.acceptAdministrators(result.administrators(),v->fail()));
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
            assertDoesNotThrow(()->d.verifyCertificate(memberCertificate,memberCertificate.field(1)));
            assertDoesNotThrow(()->b.verifyCertificate(own,own.field(1)));
            assertEquals(2,d.administrators().entries().size());
        }
    }

    // ---- 管理用 DHT の STORE / managed DHT STORE ----
    @Test void theRestoredVersionIsStoredFromTheRestoringDeviceButNotFromAThirdDevice() {
        var b=device(twoAdmins());
        var c=device(twoAdmins());
        var verifier=new ManagedVerifier(new AdminStateTrust(c),clock);
        try(var result=restoreOnB(b,backupOfA(b))) {
            assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(result.latestRecord(),null,memberB)));
            assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(result.historyRecord(),null,memberB)));
            assertEquals(ManagedVerdict.Status.INVALID,status(verifier.judgeStore(result.latestRecord(),null,member(identityC))));
            // 戻した鍵の元の持ち主からの STORE は、今までの決まり（署名者の BOUND の対応）で受ける。
            // A STORE from the original owner of the restored key is accepted under the existing rule (the signer's BOUND binding).
            assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(result.latestRecord(),null,memberA)));
            // 探して受ける道（STORE でない）は今までの決まりで受ける。
            // The lookup path (not STORE) accepts it under the existing rules.
            assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judge(result.latestRecord(),null)));
        }
    }
    /**
     * 種類 5 と種類 2 のどちらが先に届いても、ほかの端末は N+1 を受け、あとの方も通る。
     * <p>
     * Whichever of kind 5 and kind 2 arrives first, another device accepts N+1 and the later one also passes.
     */
    @Test void eitherArrivalOrderOfKindsTwoAndFiveIsAccepted() {
        var b=device(twoAdmins());
        try(var result=restoreOnB(b,backupOfA(b))) {
            for(boolean historyFirst:new boolean[]{true,false}) {
                var c=device(twoAdmins());
                var verifier=new ManagedVerifier(new AdminStateTrust(c),clock);
                var first=historyFirst?result.historyRecord():result.latestRecord();
                var second=historyFirst?result.latestRecord():result.historyRecord();
                assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(first,null,memberB)));
                assertTrue(c.acceptAdministrators(first.inner(),v->fail()));
                assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(second,null,memberB)));
                // 同じ一覧なので、受け入れても状態は変わらない。
                // It is the same list, so accepting it does not change the state.
                assertFalse(c.acceptAdministrators(second.inner(),v->fail()));
                assertEquals(1,c.administrators().version());
                // 同じ記録の再送は DUPLICATE。
                // A resend of the same record is DUPLICATE.
                assertEquals(ManagedVerdict.Status.DUPLICATE,status(verifier.judgeStore(second,second,memberB)));
            }
        }
    }

    // ---- 控えをもう一度使うこと / using the backup again ----
    @Test void theRestoringDeviceCannotRestoreAgainAfterTheRestoredVersion() {
        var b=device(twoAdmins());
        String exported=exportA(b);
        try(var result=restoreOnB(b,AdminKeyBackup.decode(exported))) {
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
        }
        var again=AdminKeyBackup.decode(exported);
        var error=assertThrows(SecurityException.class,()->restoreOnB(b,again));
        assertFalse(error.getMessage().contains("="));
        assertThrows(IllegalStateException.class,again::administratorSecret);
    }
    /**
     * 段階 1 のあと段階 2 までは、戻した鍵がまだ一覧に居るので、控えを持つ別のメンバーも同じ N+1 から戻せる（04 §8.1 の「N+2 まで効く」）。
     * <p>
     * Between stage 1 and stage 2 the restored key is still listed, so another member holding the backup can restore from the same N+1 too (04 §8.1, "effective until N+2").
     */
    @Test void anotherMemberHoldingTheBackupCanStillRestoreUntilStageTwo() {
        var b=soleDevice();
        var d=soleDevice();
        String exported=exportA(b);
        try(var first=restoreOnB(b,AdminKeyBackup.decode(exported))) {
            assertTrue(d.acceptAdministrators(first.administrators(),v->fail()));
            try(var second=restore(d,AdminKeyBackup.decode(exported),identityD,handshakeD)) {
                assertEquals(2,second.administrators().version());
                assertTrue(second.administrators().hasEntry(Crypto.ed25519Public(first.newAdministratorSecret())));
                assertArrayEquals(memberD,second.administrators().binding(Crypto.ed25519Public(second.newAdministratorSecret())).memberId());
                var verifier=new ManagedVerifier(new AdminStateTrust(d),clock);
                assertEquals(ManagedVerdict.Status.ACCEPTED,status(verifier.judgeStore(second.latestRecord(),null,memberD)));
            }
        }
    }
    @Test void nobodyCanRestoreAfterStageTwoRemovedTheRestoredKey() {
        var b=soleDevice();
        var d=soleDevice();
        String exported=exportA(b);
        try(var result=restoreOnB(b,AdminKeyBackup.decode(exported))) {
            var removed=new ArrayList<AdminBinding>();
            for(var binding:result.administrators().bindings())
                if(!Crypto.equal(binding.administratorKey(),Crypto.ed25519Public(adminA)))removed.add(binding);
            var stageTwo=AdminRecords.administrators(group,2,NOW,removed,result.newAdministratorSecret());
            for(var state:List.of(b,d)) {
                assertTrue(state.acceptAdministrators(result.administrators(),v->fail()));
                assertTrue(state.acceptAdministrators(stageTwo,v->fail()));
            }
        }
        assertThrows(SecurityException.class,()->restore(d,AdminKeyBackup.decode(exported),identityD,handshakeD));
    }
    @Test void theSameBackupObjectRestoresOnlyOnce() {
        var b=device(twoAdmins());
        var backup=backupOfA(b);
        restoreOnB(b,backup).close();
        assertThrows(IllegalStateException.class,()->restoreOnB(b,backup));
    }
    /**
     * 同じ控えを並行に渡しても、秘密を取り出せるのは 1 回だけ。
     * <p>
     * Even when the same backup is passed concurrently, the secret can be taken only once.
     */
    @Test void concurrentRestoresFromOneBackupSucceedOnlyOnce() throws Exception {
        for(int round=0;round<10;round++) {
            var b=device(twoAdmins());
            var backup=backupOfA(b);
            var start=new CountDownLatch(1);
            var made=new AtomicInteger();var refused=new AtomicInteger();
            var threads=new ArrayList<Thread>();
            for(int i=0;i<3;i++) {
                var thread=new Thread(()->{
                    try{start.await();restoreOnB(b,backup).close();made.incrementAndGet();}
                    catch(IllegalStateException closed){refused.incrementAndGet();}
                    catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
                });
                threads.add(thread);thread.start();
            }
            start.countDown();
            for(var thread:threads){thread.join();}
            assertEquals(1,made.get());assertEquals(2,refused.get());
        }
    }

    // ---- 断る条件 / refusal conditions ----
    @Test void aBackupOfAnotherGroupIsRejected() {
        var b=device(twoAdmins());
        byte[] otherGroup=AdminRecordsTest.key(50);
        var proof=AdminControl.keyProof(otherGroup,new byte[16],0,identityA,adminA);
        var otherList=AdminRecords.administrators(otherGroup,0,NOW,List.of(AdminBinding.bound(proof.administratorKey(),proof.memberId(),proof.encode())),adminA);
        var backup=AdminKeyBackup.decode(AdminKeyBackup.export(adminA,otherList,memberA));
        assertThrows(SecurityException.class,()->restoreOnB(b,backup));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void aKeyThatIsNotInTheLatestListIsRejected() {
        var b=device(List.of(bound(adminC,identityC)));
        var stray=AdminRecords.administrators(group,0,NOW,List.of(bound(adminA,identityA)),adminA);
        var backup=AdminKeyBackup.decode(AdminKeyBackup.export(adminA,stray,memberA));
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,b,certificate(identityB,handshakeB,adminC),identityB,new SecureRandom()));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void anUnknownKeyIsRejected() {
        var b=device(List.of(AdminBinding.unknown(Crypto.ed25519Public(adminA)),bound(adminC,identityC)));
        var proofList=AdminRecords.administrators(group,0,NOW,List.of(bound(adminA,identityA)),adminA);
        var backup=AdminKeyBackup.decode(AdminKeyBackup.export(adminA,proofList,memberA));
        assertThrows(SecurityException.class,()->restoreOnB(b,backup));
    }
    @Test void theDeviceTheKeyIsBoundToCannotRestoreItself() {
        var a=device(twoAdmins());
        var backup=backupOfA(a);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,a,certificate(identityA,handshakeB,adminA),identityA,new SecureRandom()));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void aDeviceThatIsAlreadyABoundAdministratorIsRejected() {
        var c=device(twoAdmins());
        var backup=backupOfA(c);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,c,certificate(identityC,handshakeB,adminA),identityC,new SecureRandom()));
    }
    @Test void aDeviceThatIsNotAMemberIsRejected() {
        var b=device(twoAdmins());
        // 身元の秘密と証明書が合わない。
        // The identity secret does not match the certificate.
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backupOfA(b),b,certificate(identityB,handshakeB,adminA),identityC,new SecureRandom()));
        // 管理者でない鍵が署名した証明書。
        // A certificate signed by a key that is not an administrator.
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backupOfA(b),b,certificate(identityB,handshakeB,AdminRecordsTest.key(51)),identityB,new SecureRandom()));
        // 失効したメンバー。
        // A revoked member.
        var revoked=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,group,1,NOW-1000,List.of(memberB),adminC);
        assertTrue(b.acceptRevocations(revoked));
        assertThrows(SecurityException.class,()->restoreOnB(b,backupOfA(b)));
    }
    @Test void anExpiredCertificateIsRejected() {
        var b=device(twoAdmins());
        var backup=backupOfA(b);
        var expired=certificate(identityB,handshakeB,adminA,NOW-AdminRecords.CERTIFICATE_LIFETIME_MILLIS-1000);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,b,expired,identityB,new SecureRandom()));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void aRecordOfAnotherKindIsRejectedAsTheCertificate() {
        var b=device(twoAdmins());
        var backup=backupOfA(b);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,b,b.revocations(),identityB,new SecureRandom()));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }
    @Test void aCertificateOfAnotherGroupIsRejected() {
        var b=device(twoAdmins());
        var backup=backupOfA(b);
        byte[] otherGroup=AdminRecordsTest.key(50);
        byte[] pub=Crypto.x25519Public(handshakeB);
        var foreign=AdminRecords.certificate(otherGroup,Crypto.ed25519Public(identityB),pub,SignaturePurpose.identityProof(identityB,otherGroup,pub),NOW-1000,adminA);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,b,foreign,identityB,new SecureRandom()));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
    }

    // ---- 秘密の扱い / handling of secrets ----
    @Test void closeWipesTheNewSecret() {
        var b=device(twoAdmins());
        var result=restoreOnB(b,backupOfA(b));
        byte[] copy=result.newAdministratorSecret();copy[0]^=1;
        assertFalse(Crypto.equal(copy,result.newAdministratorSecret()));
        result.close();
        assertThrows(IllegalStateException.class,result::newAdministratorSecret);
        assertNotNull(result.administrators());
    }
    @Test void argumentsAreCheckedAndTheBackupIsStillClosed() {
        var b=device(twoAdmins());
        var shortSecret=backupOfA(b);
        assertThrows(IllegalArgumentException.class,()->AdminRestore.prepare(shortSecret,b,certificate(identityB,handshakeB,adminA),new byte[31],new SecureRandom()));
        assertThrows(IllegalStateException.class,shortSecret::administratorSecret);
        var noState=backupOfA(b);
        assertThrows(NullPointerException.class,()->AdminRestore.prepare(noState,null,certificate(identityB,handshakeB,adminA),identityB,new SecureRandom()));
        assertThrows(IllegalStateException.class,noState::administratorSecret);
        assertThrows(NullPointerException.class,()->AdminRestore.prepare(null,b,certificate(identityB,handshakeB,adminA),identityB,new SecureRandom()));
    }
    /**
     * 外側の記録は署名から 24 時間で切れる（戻した秘密を消したあとは作り直せない）。
     * <p>
     * The outer records expire 24 hours after signing (they cannot be remade once the restored secret is wiped).
     */
    @Test void theOuterRecordsExpireOneDayAfterSigning() {
        var b=device(twoAdmins());
        try(var result=restoreOnB(b,backupOfA(b))) {
            for(ManagedDhtRecord record:List.of(result.latestRecord(),result.historyRecord()))
                assertEquals(NOW+io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtLimits.RECORD_LIFETIME_MILLIS,record.expiresAt());
        }
    }
    /**
     * 手元の最新の一覧がすでに上限（{@link AdminRecords#MAX_ENTRIES}）のときは、新しい鍵を足せないので断り、控えは閉じる。断る文に秘密は入れない。
     * <p>
     * When the latest local list is already at the limit ({@link AdminRecords#MAX_ENTRIES}), a new key cannot be added, so it is refused and the backup is closed. The message contains no secret.
     */
    @Test void aListAtTheLimitIsRejectedAndTheBackupIsClosed() {
        var bindings=new ArrayList<AdminBinding>();
        bindings.add(bound(adminA,identityA));
        for(int i=1;bindings.size()<AdminRecords.MAX_ENTRIES;i++) {
            byte[] key=new byte[32];key[0]=(byte)0xff;key[1]=(byte)(i>>>16);key[2]=(byte)(i>>>8);key[3]=(byte)i;
            bindings.add(AdminBinding.unknown(key));
        }
        var b=device(bindings,adminA);
        assertEquals(AdminRecords.MAX_ENTRIES,b.administrators().entries().size());
        var backup=backupOfA(b);
        var error=assertThrows(IllegalArgumentException.class,()->restoreOnB(b,backup));
        assertTrue(error.getMessage().contains("上限"),"limit message");assertFalse(error.getMessage().contains("="));
        assertThrows(IllegalStateException.class,backup::administratorSecret);
        assertEquals(0,b.administrators().version());
    }
}
