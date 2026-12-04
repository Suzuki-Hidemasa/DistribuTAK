// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.AdminStateTrust;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtKeys;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerdict;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerifier;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 管理者の鍵の控えから戻す入口（案 (b)。04 §8.1・§4.5）の試験。秘密は固定の公開の試験の値だけを使い、失敗の表示に出さない。
 * <p>
 * Tests for the entry that restores from an administrator key backup (option (b), 04 §8.1, §4.5). Only fixed public test values are used as secrets, and they are not shown in failure messages.
 */
class AdminRestoreTest {
    static final long NOW=1_700_000_000_000L;
    final Clock clock=Clock.fixed(Instant.ofEpochMilli(NOW),ZoneOffset.UTC);
    final byte[] group=AdminRecordsTest.key(40);
    // 管理者 A（なくした端末）と管理者 C の鍵、端末 A・B・C の身元と握手の鍵。
    // Administrator keys of A (the lost device) and C, and the identity and handshake keys of devices A, B and C.
    final byte[] adminA=AdminRecordsTest.key(41);
    final byte[] adminC=AdminRecordsTest.key(42);
    final byte[] identityA=AdminRecordsTest.key(43);
    final byte[] identityB=AdminRecordsTest.key(44);
    final byte[] identityC=AdminRecordsTest.key(45);
    final byte[] handshakeB=AdminRecordsTest.key(46);
    final byte[] memberA=member(identityA);
    final byte[] memberB=member(identityB);

    static byte[] member(byte[] identitySecret) { return Crypto.blake2s(Crypto.ed25519Public(identitySecret)); }
    AdminBinding bound(byte[] key,byte[] identity) {
        var proof=AdminControl.keyProof(group,new byte[16],0,identity,key);
        return AdminBinding.bound(proof.administratorKey(),proof.memberId(),proof.encode());
    }
    /**
     * 版 0 の一覧と最初の失効の一覧を持つ端末の状態。どちらも C が署名する。
     * <p>
     * The state of a device holding the version-0 list and the initial revocation list. C signs both.
     */
    AdminState device(List<AdminBinding> bindings) {
        var first=AdminRecords.administrators(group,0,NOW-2000,bindings,adminC);
        var state=new AdminState(group,Crypto.ed25519Public(adminC),clock,new InMemoryAdminRecordStore());
        state.bootstrap(first,AdminRecords.signAnchor(first,adminC));
        state.acceptRevocations(AdminRecords.initialRevocations(group,NOW-2000,adminC));
        return state;
    }
    List<AdminBinding> twoAdmins() { return List.of(bound(adminA,identityA),bound(adminC,identityC)); }
    AdminRecords.Record certificate(byte[] identity,byte[] handshake,byte[] signer) {
        byte[] pub=Crypto.x25519Public(handshake);
        return AdminRecords.certificate(group,Crypto.ed25519Public(identity),pub,SignaturePurpose.identityProof(identity,group,pub),NOW-1000,signer);
    }
    AdminKeyBackup backupOfA(AdminState state) { return AdminKeyBackup.decode(AdminKeyBackup.export(adminA,state.administrators(),memberA)); }
    AdminRestore.Result restoreOnB(AdminState state,AdminKeyBackup backup) {
        return AdminRestore.prepare(backup,state,certificate(identityB,handshakeB,adminA),identityB,clock,new SecureRandom());
    }
    static void assertSameSecret(byte[] expected,byte[] actual) { assertTrue(Crypto.equal(expected,actual),"secret differs"); }

    @Test void restoreBuildsOneVersionThatAddsTheNewKeyAndRemovesTheRestoredKey() {
        var state=device(twoAdmins());
        var backup=backupOfA(state);
        try(var result=restoreOnB(state,backup)) {
            var list=result.administrators();
            assertEquals(1,list.version());
            assertArrayEquals(Crypto.ed25519Public(adminA),list.signer());
            assertFalse(list.hasEntry(Crypto.ed25519Public(adminA)));
            byte[] newKey=Crypto.ed25519Public(result.newAdministratorSecret());
            var added=list.binding(newKey);
            assertEquals(AdminBinding.State.BOUND,added.state());assertArrayEquals(memberB,added.memberId());
            // C の対応はそのまま残る。
            // C's binding is kept as it was.
            assertArrayEquals(state.administrators().binding(Crypto.ed25519Public(adminC)).encode(),list.binding(Crypto.ed25519Public(adminC)).encode());
            assertEquals(2,list.entries().size());
            assertTrue(state.continuesChain(list));
            // 外側の記録（種類 2・5）は、戻した鍵が N を名指して署名する。
            // The outer records (kinds 2 and 5) are signed by the restored key and name version N.
            for(var record:List.of(result.latestRecord(),result.historyRecord())) {
                assertArrayEquals(Crypto.ed25519Public(adminA),record.signer());
                assertEquals(0,record.adminVersion());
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
    @Test void otherDevicesAcceptTheRestoredVersionAndTheChainDoesNotBreak() {
        var b=device(twoAdmins());
        var c=device(twoAdmins());
        try(var result=restoreOnB(b,backupOfA(b))) {
            assertTrue(c.acceptAdministrators(result.administrators(),v->fail()));
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
            assertEquals(1,c.administrators().version());
            // 新しい管理者の鍵は、次の版にも署名できる（鎖が続く）。
            // The new administrator key can sign the next version too (the chain continues).
            var next=AdminRecords.administrators(group,2,NOW,c.administrators().bindings(),result.newAdministratorSecret());
            assertTrue(c.acceptAdministrators(next,v->fail()));
        }
    }
    @Test void theRestoredVersionIsStoredFromTheRestoringDeviceButNotFromAThirdDevice() {
        var b=device(twoAdmins());
        var c=device(twoAdmins());
        var verifier=new ManagedVerifier(new AdminStateTrust(c),clock);
        try(var result=restoreOnB(b,backupOfA(b))) {
            assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judgeStore(result.latestRecord(),null,memberB).status());
            assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judgeStore(result.historyRecord(),null,memberB).status());
            assertEquals(ManagedVerdict.Status.INVALID,verifier.judgeStore(result.latestRecord(),null,member(identityC)).status());
            // 探して受ける道（STORE でない）は、今までの自己削除の決まりで受ける。
            // The lookup path (not STORE) accepts it under the existing self-removal rule.
            assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judge(result.latestRecord(),null).status());
        }
    }
    @Test void anOldBackupCannotBeRestoredAgainAfterTheKeyWasRemoved() {
        var b=device(twoAdmins());
        String exported=AdminKeyBackup.export(adminA,b.administrators(),memberA);
        try(var result=restoreOnB(b,AdminKeyBackup.decode(exported))) {
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
        }
        var again=AdminKeyBackup.decode(exported);
        var error=assertThrows(SecurityException.class,()->restoreOnB(b,again));
        assertFalse(error.getMessage().contains("="));
        assertThrows(IllegalStateException.class,again::administratorSecret);
    }
    @Test void theSameBackupObjectRestoresOnlyOnce() {
        var b=device(twoAdmins());
        var backup=backupOfA(b);
        restoreOnB(b,backup).close();
        assertThrows(IllegalStateException.class,()->restoreOnB(b,backup));
    }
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
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,b,certificate(identityB,handshakeB,adminC),identityB,clock,new SecureRandom()));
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
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,a,certificate(identityA,handshakeB,adminA),identityA,clock,new SecureRandom()));
    }
    @Test void aDeviceThatIsAlreadyABoundAdministratorIsRejected() {
        var c=device(twoAdmins());
        var backup=backupOfA(c);
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backup,c,certificate(identityC,handshakeB,adminA),identityC,clock,new SecureRandom()));
    }
    @Test void aDeviceThatIsNotAMemberIsRejected() {
        var b=device(twoAdmins());
        // 身元の秘密と証明書が合わない。
        // The identity secret does not match the certificate.
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backupOfA(b),b,certificate(identityB,handshakeB,adminA),identityC,clock,new SecureRandom()));
        // 管理者でない鍵が署名した証明書。
        // A certificate signed by a key that is not an administrator.
        assertThrows(SecurityException.class,()->AdminRestore.prepare(backupOfA(b),b,certificate(identityB,handshakeB,AdminRecordsTest.key(51)),identityB,clock,new SecureRandom()));
        // 失効したメンバー。
        // A revoked member.
        var revoked=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,group,1,NOW-1000,List.of(memberB),adminC);
        assertTrue(b.acceptRevocations(revoked));
        assertThrows(SecurityException.class,()->restoreOnB(b,backupOfA(b)));
    }
    @Test void certificatesSignedByTheRestoredKeyStopBeingValidAndTheNewCertificateTakesOver() {
        var b=device(twoAdmins());
        var oldCertificate=certificate(identityB,handshakeB,adminA);
        try(var result=restoreOnB(b,backupOfA(b))) {
            var fresh=result.certificate();
            assertArrayEquals(Crypto.ed25519Public(result.newAdministratorSecret()),fresh.signer());
            assertArrayEquals(oldCertificate.field(0),fresh.field(0));assertArrayEquals(oldCertificate.field(1),fresh.field(1));
            // 版 N では新しい鍵はまだ管理者でないので、新しい証明書は通らない。
            // At version N the new key is not an administrator yet, so the new certificate does not pass.
            assertThrows(SecurityException.class,()->b.verifyCertificate(fresh,fresh.field(1)));
            assertTrue(b.acceptAdministrators(result.administrators(),v->fail()));
            b.verifyCertificate(fresh,fresh.field(1));
            // 戻した鍵が出した証明書は、N+1 で署名者が外れるので通らなくなる（メンバー全員の出し直しは次の段の課題）。
            // Certificates issued by the restored key stop passing at N+1 because the signer is removed (reissuing every member's certificate is left for the next stage).
            assertThrows(SecurityException.class,()->b.verifyCertificate(oldCertificate,oldCertificate.field(1)));
        }
    }
    /**
     * 戻した鍵がただ 1 人の管理者のとき。N+1 は新しい鍵だけの一覧になり、ほかの端末も受け入れる。
     * 戻した鍵が出したほかのメンバーの証明書は、ほかの端末でも N+1 のあと通らなくなる（出し直しは未決）。
     * <p>
     * When the restored key is the only administrator. N+1 becomes a list with only the new key, and other devices accept it too.
     * Certificates of other members issued by the restored key stop passing on other devices after N+1 (reissuing them is undecided).
     */
    @Test void soleAdministratorRestoreLeavesOnlyTheNewKeyAndOtherMembersCertificatesStopPassing() {
        byte[] identityD=AdminRecordsTest.key(47);
        byte[] handshakeD=AdminRecordsTest.key(48);
        var first=AdminRecords.administrators(group,0,NOW-2000,List.of(bound(adminA,identityA)),adminA);
        var b=new AdminState(group,Crypto.ed25519Public(adminA),clock,new InMemoryAdminRecordStore());
        var d=new AdminState(group,Crypto.ed25519Public(adminA),clock,new InMemoryAdminRecordStore());
        for(var state:List.of(b,d)) {
            state.bootstrap(first,AdminRecords.signAnchor(first,adminA));
            state.acceptRevocations(AdminRecords.initialRevocations(group,NOW-2000,adminA));
        }
        var memberD=certificate(identityD,handshakeD,adminA);
        d.verifyCertificate(memberD,memberD.field(1));
        try(var result=restoreOnB(b,backupOfA(b))) {
            var list=result.administrators();
            assertEquals(1,list.entries().size());
            assertTrue(list.hasEntry(Crypto.ed25519Public(result.newAdministratorSecret())));
            assertTrue(d.acceptAdministrators(list,v->fail()));
            assertThrows(SecurityException.class,()->d.verifyCertificate(memberD,memberD.field(1)));
            d.verifyCertificate(result.certificate(),result.certificate().field(1));
        }
    }
    @Test void closeWipesTheNewSecret() {
        var b=device(twoAdmins());
        var result=restoreOnB(b,backupOfA(b));
        byte[] copy=result.newAdministratorSecret();copy[0]^=1;
        assertFalse(Crypto.equal(copy,result.newAdministratorSecret()));
        result.close();
        assertThrows(IllegalStateException.class,result::newAdministratorSecret);
        assertNotNull(result.administrators());
    }
    @Test void argumentsAreChecked() {
        var b=device(twoAdmins());
        assertThrows(IllegalArgumentException.class,()->AdminRestore.prepare(backupOfA(b),b,certificate(identityB,handshakeB,adminA),new byte[31],clock,new SecureRandom()));
        assertThrows(NullPointerException.class,()->AdminRestore.prepare(null,b,certificate(identityB,handshakeB,adminA),identityB,clock,new SecureRandom()));
    }
}
