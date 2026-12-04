// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core.dht;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminBinding;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminControl;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminProofFixtures;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminState;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.InMemoryAdminRecordStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedDhtRecordTest.*;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerdict.Status.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 管理用 DHT 記録の権限・版・競合の判定（04 §4.5）。本物の {@link AdminState} を信頼済みの鎖として使う。
 * <p>
 * The authority, version and conflict verdicts for managed DHT records (04 §4.5), using a real {@link AdminState}
 * as the trusted chain.
 */
class ManagedVerifierTest {
    static final long DAY=DhtLimits.RECORD_LIFETIME_MILLIS,FUTURE=300_000;
    private final Clock clock=Clock.fixed(Instant.ofEpochMilli(NOW),ZoneOffset.UTC);
    private AdminState state;
    private ManagedVerifier verifier;
    ManagedVerifier verifierForPending(){return verifier;}

    @BeforeEach void setUp() {
        state=new AdminState(GROUP,pub(1),clock,new InMemoryAdminRecordStore());
        var first=list(0,NOW-2000,1,1,2);
        state.bootstrap(first,AdminRecords.signAnchor(first,secret(1)));
        verifier=new ManagedVerifier(new AdminStateTrust(state),clock);
    }

    // ---- 補助 / helpers ----
    /** 管理者の一覧（所持証明つき）。signer は署名する管理者の番号。 / An administrator list with proofs; signer is the signing administrator's number. */
    AdminRecords.Record list(long version,long signedAt,int signer,int... who) {
        var keys=new ArrayList<byte[]>();for(int n:who)keys.add(pub(n));
        return AdminProofFixtures.list(GROUP,version,signedAt,keys,secret(signer),secret(1),secret(2),secret(3),secret(4));
    }
    AdminRecords.Record revocationList(long version,long signedAt,int signer,int count) {
        return AdminRecords.list(AdminRecords.Kind.REVOCATIONS,GROUP,version,signedAt,members(count),secret(signer));
    }
    byte[] digestAt(long version){return Crypto.blake2s(state.administratorsAt(version).signedBytes());}
    /** 外側が信頼済みの版 adminVersion を名指しする記録。 / A record whose outer layer names the trusted version adminVersion. */
    ManagedDhtRecord record(int kind,AdminRecords.Record inner,int outerSigner,long seq,long adminVersion,long signedAt) {
        return ManagedDhtRecord.issue(kind,GROUP,secret(outerSigner),inner,seq,adminVersion,digestAt(adminVersion),signedAt,null);
    }
    ManagedDhtRecord latestAdmins(AdminRecords.Record inner,int outerSigner,long adminVersion) {
        return record(DhtKeys.LATEST_ADMINS,inner,outerSigner,1,adminVersion,inner.signedAt());
    }
    ManagedDhtRecord latestRevocations(AdminRecords.Record inner,int outerSigner,long adminVersion) {
        return record(DhtKeys.LATEST_REVOCATIONS,inner,outerSigner,1,adminVersion,NOW);
    }
    ManagedDhtRecord history(AdminRecords.Record inner,int outerSigner,long adminVersion) {
        return record(DhtKeys.ADMIN_HISTORY,inner,outerSigner,0,adminVersion,NOW);
    }
    /** 手元の信頼済みの鎖を、署名者 signer で版 version の一覧まで進める。 / Advances the trusted chain to the given list. */
    void advance(long version,int signer,int... who) {
        assertTrue(state.acceptAdministrators(list(version,NOW-1000,signer,who),v->fail()));
    }
    ManagedVerdict judge(ManagedDhtRecord candidate,ManagedDhtRecord held){return verifier.judge(candidate,held);}
    void expect(ManagedVerdict.Status status,ManagedVerdict verdict){assertEquals(status,verdict.status());}

    // ---- 管理者の一覧（種類 2） / administrator list (kind 2) ----
    @Test void nextListChainedFromTheTrustedLatestIsAccepted() {
        expect(ACCEPTED,judge(latestAdmins(list(1,NOW,1,1,2,3),1,0),null));
    }
    @Test void aListWhoseSignerIsNotInThePreviousVersionIsRefused() {
        expect(INVALID,judge(latestAdmins(list(1,NOW,3,1,2,3),1,0),null));
    }
    @Test void anOuterDigestThatDoesNotMatchTheNamedListIsRefused() {
        var inner=list(1,NOW,1,1,2,3);
        var wrongDigest=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),inner,1,0,digest(9),NOW,null);
        expect(INVALID,judge(wrongDigest,null));
    }
    @Test void anOuterSignerWhoIsNotAnAdministratorIsRefused() {
        expect(INVALID,judge(latestAdmins(list(1,NOW,1,1,2,3),4,0),null));
    }
    @Test void anOuterThatNamesAFutureAdministratorVersionNeedsThatVersion() {
        var inner=list(1,NOW,1,1,2,3);
        var future=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),inner,1,5,digest(9),NOW,null);
        var verdict=judge(future,null);
        expect(NEEDS_VERSION,verdict);assertEquals(1,verdict.neededVersion());
    }
    @Test void aListTwoVersionsAheadNeedsTheMissingVersion() {
        var verdict=judge(latestAdmins(list(2,NOW,1,1,2,3),1,0),null);
        expect(NEEDS_VERSION,verdict);assertEquals(1,verdict.neededVersion());
    }
    @Test void anOuterThatDoesNotNameThePreviousVersionIsRefused() {
        advance(1,1,1,2,3);
        // 版 2 は外側が版 1 を名指さなければならない。版 0 を名指すものは受けない。
        // Version 2 must be named against version 1; a record naming version 0 is refused.
        expect(INVALID,judge(latestAdmins(list(2,NOW,1,1,2,3),1,0),null));
        expect(ACCEPTED,judge(latestAdmins(list(2,NOW,1,1,2,3),1,1),null));
    }
    @Test void anOlderListThanTheTrustedLatestIsOld() {
        advance(1,1,1,2,3);
        expect(OLD,judge(latestAdmins(list(0,NOW-2000,1,1,2),1,1),null));
    }
    @Test void aSameVersionCompetitorMustOutrankTheTrustedListAndChainFromThePreviousVersion() {
        advance(1,1,1,2,3);
        // 版 1 の別の中身。信頼済みの版 1（NOW-1000）より新しければ受ける。
        // A different version-1 payload is accepted only if it outranks the trusted version 1 (NOW-1000).
        expect(ACCEPTED,judge(latestAdmins(list(1,NOW,2,1,2),2,0),null));
        expect(OLD,judge(latestAdmins(list(1,NOW-2000,2,1,2),2,0),null));
        // 前の版に鎖でつながらない署名者は受けない（3 は版 0 の管理者ではない）。
        // A signer outside the previous version does not chain (3 is not an administrator of version 0).
        expect(INVALID,judge(latestAdmins(list(1,NOW,3,1,2,3),2,0),null));
        // 外側が前の版（0）を名指さないものは受けない。
        // An outer layer that does not name the previous version (0) is refused.
        expect(INVALID,judge(latestAdmins(list(1,NOW,2,1,2),2,1),null));
    }
    @Test void theTrustedListItselfRepublishedByAnotherAdministratorIsAcceptedOnce() {
        advance(1,1,1,2,3);
        var trusted=state.administratorsAt(1);
        var held=latestAdmins(trusted,1,1);
        expect(DUPLICATE,judge(held,held));
        expect(ACCEPTED,judge(latestAdmins(trusted,2,1),null));
    }
    @Test void anExpiredOrTooFarFutureOuterIsRefusedAtTheBoundary() {
        var inner=list(1,NOW,1,1,2,3);
        // 期限ちょうど（signedAt+24 時間 = 今）は期限切れ。1 ミリ秒前は有効。
        // Exactly at expiry (signedAt + 24 h = now) is expired; one millisecond earlier is valid.
        expect(INVALID,judge(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW-DAY),null));
        expect(ACCEPTED,judge(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW-DAY+1),null));
        // 5 分ちょうどの先の時刻は有効、1 ミリ秒先は拒否。
        // Exactly five minutes ahead is valid; one millisecond more is refused.
        expect(ACCEPTED,judge(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW+FUTURE),null));
        expect(INVALID,judge(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW+FUTURE+1),null));
    }

    // ---- 失効の一覧（種類 3） / revocation list (kind 3) ----
    @Test void aRevocationListSignedByAnAdministratorIsAccepted() {
        expect(ACCEPTED,judge(latestRevocations(revocationList(1,NOW,1,2),2,0),null));
    }
    @Test void aRevocationListSignedByANonAdministratorIsRefused() {
        expect(INVALID,judge(latestRevocations(revocationList(1,NOW,4,2),1,0),null));
    }
    @Test void aRevocationInnerSignedTooFarInTheFutureIsRefused() {
        expect(ACCEPTED,judge(latestRevocations(revocationList(1,NOW+FUTURE,1,2),1,0),null));
        expect(INVALID,judge(latestRevocations(revocationList(1,NOW+FUTURE+1,1,2),1,0),null));
    }
    @Test void aHigherRevocationListReplacesAndALowerOneIsOld() {
        var held=latestRevocations(revocationList(3,NOW,1,2),1,0);
        expect(ACCEPTED,judge(latestRevocations(revocationList(4,NOW,1,2),1,0),held));
        expect(OLD,judge(latestRevocations(revocationList(2,NOW,1,2),1,0),held));
        expect(OLD,judge(latestRevocations(revocationList(3,NOW-1,1,2),1,0),held));
    }
    @Test void theSameRevocationListWithADifferentOuterIsKeptByOuterTimeThenSequence() {
        var inner=revocationList(3,NOW,1,2);
        var held=record(DhtKeys.LATEST_REVOCATIONS,inner,1,5,0,NOW-1000);
        expect(DUPLICATE,judge(held,held));
        // 外側の時刻が新しければ、順位は内側のままで外側を取り替える。
        // A later outer time replaces the outer layer while the inner rank is unchanged.
        expect(ACCEPTED,judge(record(DhtKeys.LATEST_REVOCATIONS,inner,2,1,0,NOW-999),held));
        // 時刻が同じなら番号の大きい方。同じ番号・時刻なら取り替えない。
        // With equal time the higher sequence wins; equal time and sequence do not replace.
        expect(ACCEPTED,judge(record(DhtKeys.LATEST_REVOCATIONS,inner,2,6,0,NOW-1000),held));
        expect(DUPLICATE,judge(record(DhtKeys.LATEST_REVOCATIONS,inner,2,5,0,NOW-1000),held));
        expect(DUPLICATE,judge(record(DhtKeys.LATEST_REVOCATIONS,inner,2,9,0,NOW-2000),held));
    }
    @Test void anOuterSequenceOrTimeNeverOverturnsTheInnerRank() {
        var held=record(DhtKeys.LATEST_REVOCATIONS,revocationList(3,NOW,1,2),1,1,0,NOW-1000);
        var lowerInnerButNewerOuter=record(DhtKeys.LATEST_REVOCATIONS,revocationList(2,NOW,1,2),1,99,0,NOW);
        expect(OLD,judge(lowerInnerButNewerOuter,held));
    }
    @Test void aRevocationListFromARemovedSignerIsKeptButNeverOverturnedByAnEqualOrLowerVersion() {
        var held=latestRevocations(revocationList(3,NOW-5000,2,2),2,0);
        advance(1,1,1,3);
        // 2 は外された。版が同じか低い R は、時刻が新しくても受けない。
        // 2 was removed. An R with an equal or lower version is not accepted even with a newer time.
        expect(OLD,judge(latestRevocations(revocationList(3,NOW,1,2),1,1),held));
        expect(OLD,judge(latestRevocations(revocationList(2,NOW,1,2),1,1),held));
        expect(ACCEPTED,judge(latestRevocations(revocationList(4,NOW,1,2),1,1),held));
        // 外された署名者の新しい失効の一覧・外された署名者の外側は受けない。
        // A new list from the removed signer, or an outer signed by the removed signer, is refused.
        expect(INVALID,judge(latestRevocations(revocationList(5,NOW,2,2),1,1),held));
        expect(INVALID,judge(latestRevocations(revocationList(5,NOW,1,2),2,1),held));
    }

    // ---- 管理者の履歴（種類 5） / administrator history (kind 5) ----
    @Test void historyOfATrustedVersionIsAcceptedOnlyWhenThePayloadIsIdentical() {
        advance(1,1,1,2,3);
        expect(ACCEPTED,judge(history(state.administratorsAt(0),1,1),null));
        expect(ACCEPTED,judge(history(state.administratorsAt(1),1,1),null));
        // 版 0 の別の中身は、信頼済みの版 0 と違うので受けない。
        // A different payload for version 0 differs from the trusted version 0 and is refused.
        expect(INVALID,judge(history(list(0,NOW-1,1,1,2),1,1),null));
    }
    @Test void historyForTheNextVersionFollowsTheChainRule() {
        advance(1,1,1,2,3);
        expect(ACCEPTED,judge(history(list(2,NOW,3,1,2,3),1,1),null));
        expect(INVALID,judge(history(list(2,NOW,4,1,2,3,4),1,1),null));
        var verdict=judge(history(list(3,NOW,1,1,2,3),1,1),null);
        expect(NEEDS_VERSION,verdict);assertEquals(2,verdict.neededVersion());
    }
    @Test void historyRecordsAreRankedByTheirInnerRecordLikeAnyOther() {
        advance(1,1,1,2,3);
        var held=history(state.administratorsAt(1),1,1);
        expect(DUPLICATE,judge(held,held));
        expect(ACCEPTED,judge(history(state.administratorsAt(1),2,1),null));
    }

    // ---- 自己削除（種類 2・5） / self-removal (kinds 2 and 5) ----
    @Test void selfRemovalIsAcceptedForLatestAndHistoryWithoutChangingTrust() {
        var inner=list(1,NOW,1,2);
        expect(ACCEPTED,judge(latestAdmins(inner,1,0),null));
        expect(ACCEPTED,judge(history(inner,1,0),null));
        assertEquals(0,state.administrators().version());
    }
    @Test void selfRemovalRequiresTheSameInnerAndOuterSigner() {
        expect(INVALID,judge(latestAdmins(list(1,NOW,1,2),2,0),null));
    }
    @Test void selfRemovalRequiresTheExactPreviousDigest() {
        var candidate=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),list(1,NOW,1,2),1,0,digest(99),NOW,null);
        expect(INVALID,judge(candidate,null));
    }
    @Test void selfRemovalRequiresASignerInThePreviousList() {
        expect(INVALID,judge(latestAdmins(list(1,NOW,3,2),3,0),null));
    }
    @Test void selfRemovalCannotRemoveTheLastAdministrator() {
        assertThrows(IllegalArgumentException.class,()->list(1,NOW,1));
    }
    @Test void selfRemovalStoreRequiresTheAuthenticatedBoundMember() {
        var candidate=latestAdmins(list(1,NOW,1,2),1,0);
        var member=state.administrators().binding(pub(1)).memberId();
        expect(ACCEPTED,verifier.judgeStore(candidate,null,member));
        expect(INVALID,verifier.judgeStore(candidate,null,digest(99)));
        expect(INVALID,verifier.judgeStore(candidate,null,null));
        expect(INVALID,verifier.judgeStore(candidate,null,new byte[31]));
    }
    @Test void storeCannotUseAnUnknownAdministratorBinding() {
        var first=AdminRecords.list(AdminRecords.Kind.ADMINS,GROUP,0,NOW-2000,java.util.List.of(pub(1),pub(2)),secret(1));
        state=new AdminState(GROUP,pub(1),clock,new InMemoryAdminRecordStore());
        state.bootstrap(first,AdminRecords.signAnchor(first,secret(1)));
        verifier=new ManagedVerifier(new AdminStateTrust(state),clock);
        expect(INVALID,verifier.judgeStore(latestAdmins(list(1,NOW,1,2),1,0),null,digest(99)));
    }
    @Test void anAcceptedSelfRemovalIsIdempotentAfterTheSignerIsRemoved() {
        var inner=list(1,NOW,1,2);
        var held=latestAdmins(inner,1,0);
        assertTrue(state.acceptAdministrators(inner,v->fail()));
        long expiry=held.expiresAt();
        expect(DUPLICATE,judge(held,held));
        expect(DUPLICATE,verifier.judgeStore(held,held,state.administratorsAt(0).binding(pub(1)).memberId()));
        assertEquals(expiry,held.expiresAt());
        expect(INVALID,judge(record(DhtKeys.LATEST_ADMINS,inner,1,2,0,NOW+1),held));
        expect(INVALID,judge(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW),null));
        expect(ACCEPTED,judge(record(DhtKeys.LATEST_ADMINS,inner,2,2,1,NOW+1),held));
    }
    @Test void selfRemovalCannotExtendCustodyBeforeTheListIsApplied() {
        var inner=list(1,NOW,1,2);var held=latestAdmins(inner,1,0);
        expect(DUPLICATE,judge(held,held));
        expect(INVALID,judge(record(DhtKeys.LATEST_ADMINS,inner,1,2,0,NOW+1),held));
    }
    @Test void removedSignerCannotPublishADifferentSelfRemovalAtTheSameVersion() {
        advance(1,1,2);
        expect(INVALID,judge(latestAdmins(list(1,NOW,1,2,3),1,0),null));
    }
    @Test void removedSignerCannotSkipVersionsOrRestoreAPastSelfRemoval() {
        advance(1,1,2);
        expect(INVALID,judge(latestAdmins(list(3,NOW,1,2),1,0),null));
        advance(2,2,2);
        expect(INVALID,judge(history(list(1,NOW,1,2),1,0),null));
    }
    @Test void selfRemovalMustNameTheImmediatelyPreviousVersion() {
        advance(1,1,1,2);
        expect(INVALID,judge(latestAdmins(list(2,NOW,1,2),1,0),null));
    }
    @Test void removedSignerCanWinBackOnlyWithAChainedHigherLatestListContainingItself() {
        advance(1,1,2);
        var winner=list(1,NOW,1,1,2);
        expect(ACCEPTED,judge(latestAdmins(winner,1,0),null));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(winner,1,0),null,state.administratorsAt(0).binding(pub(1)).memberId()));
        expect(INVALID,judge(history(winner,1,0),null));
        expect(INVALID,judge(latestAdmins(list(1,NOW-2000,1,1,2),1,0),null));
    }

    // ---- 控えから戻した鍵で新しい鍵を足すこと（案 A の段階 1。04 §4.5・§8.1） ----
    // ---- adding a new key with a key restored from a backup (stage 1 of option A, 04 §4.5, §8.1) ----
    final byte[] identityX=secret(70);
    final byte[] identityY=secret(71);
    byte[] memberOf(byte[] identity){return Crypto.blake2s(Crypto.ed25519Public(identity));}
    /**
     * 管理者 n の鍵を、身元 identity に BOUND で結ぶ。
     * <p>
     * Binds administrator n's key to the identity as BOUND.
     */
    AdminBinding boundTo(int n,byte[] identity){
        var proof=AdminControl.keyProof(GROUP,new byte[16],0,identity,secret(n));
        return AdminBinding.bound(pub(n),proof.memberId(),proof.encode());
    }
    AdminBinding kept(int n){return state.administrators().binding(pub(n));}
    /**
     * 管理者 signer の鍵（戻した鍵）が署名する版 1。
     * <p>
     * Version 1 signed by administrator signer's key (the restored key).
     */
    AdminRecords.Record addition(int signer,long signedAt,AdminBinding... bindings){return AdminRecords.administrators(GROUP,1,signedAt,java.util.List.of(bindings),secret(signer));}
    AdminRecords.Record addition(AdminBinding... bindings){return addition(1,NOW,bindings);}
    byte[] identityOf(int n){return Crypto.blake2s(Crypto.concat(new byte[]{73,68},secret(n)));}

    @Test void restoredKeyAdditionIsStoredFromTheNewMember() {
        var inner=addition(kept(1),kept(2),boundTo(3,identityX));
        assertTrue(state.continuesChain(inner));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityX)));
        expect(ACCEPTED,verifier.judgeStore(history(inner,1,0),null,memberOf(identityX)));
        // STORE でない道は今までどおり。
        // The non-STORE path is unchanged.
        expect(ACCEPTED,judge(latestAdmins(inner,1,0),null));
        // 戻した鍵の元の持ち主からの STORE は、今までの決まりで受ける。
        // A STORE from the original owner of the restored key is accepted under the existing rule.
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityOf(1))));
        assertEquals(0,state.administrators().version());
    }
    @Test void additionRequiresTheAddedKeyToBeBoundToTheSender() {
        var inner=addition(kept(1),kept(2),boundTo(3,identityX));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityY)));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityOf(2))));
    }
    @Test void additionOfAnUnknownKeyIsRefused() {
        var inner=addition(kept(1),kept(2),AdminBinding.unknown(pub(3)));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityX)));
    }
    @Test void additionAddsExactlyOneKeyAndKeepsEveryOtherBinding() {
        byte[] x=memberOf(identityX);
        // 2 つの鍵を BOUND で足す。
        // Two keys are added as BOUND.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(1),kept(2),boundTo(3,identityX),boundTo(4,identityY)),1,0),null,x));
        // 何も足さない。
        // Nothing is added.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(1),kept(2)),1,0),null,x));
        // 戻した鍵を外す（案 (b) の形）。自己削除になり、送り手が署名者の BOUND 先でないので断る。
        // The restored key is removed (the shape of option (b)). It becomes a self-removal and is refused because the sender is not the signer's BOUND member.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(2),boundTo(3,identityX)),1,0),null,x));
        // ほかの管理者を外す。
        // Another administrator is removed.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(1),boundTo(3,identityX)),1,0),null,x));
        // ほかの管理者の対応を書き換える（別の所持証明に差し替える）。
        // Another administrator's binding is rewritten (replaced by a different possession proof).
        var proof=AdminControl.keyProof(GROUP,new byte[]{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},0,identityOf(2),secret(2));
        var rewritten=AdminBinding.bound(pub(2),proof.memberId(),proof.encode());
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(1),rewritten,boundTo(3,identityX)),1,0),null,x));
    }
    @Test void additionNeedsTheSameInnerAndOuterSigner() {
        byte[] x=memberOf(identityX);
        // 内側を 2、外側を 1 が署名する。
        // Administrator 2 signs the inner layer and administrator 1 the outer.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(2,NOW,kept(1),kept(2),boundTo(3,identityX)),1,0),null,x));
        // 内側を 1、外側を 2 が署名する。
        // Administrator 1 signs the inner layer and administrator 2 the outer.
        expect(INVALID,verifier.judgeStore(latestAdmins(addition(kept(1),kept(2),boundTo(3,identityX)),2,0),null,x));
    }
    @Test void additionByAnUnknownSignerIsRefused() {
        var first=AdminRecords.list(AdminRecords.Kind.ADMINS,GROUP,0,NOW-2000,java.util.List.of(pub(1),pub(2)),secret(1));
        state=new AdminState(GROUP,pub(1),clock,new InMemoryAdminRecordStore());
        state.bootstrap(first,AdminRecords.signAnchor(first,secret(1)));
        verifier=new ManagedVerifier(new AdminStateTrust(state),clock);
        var inner=addition(AdminBinding.unknown(pub(1)),AdminBinding.unknown(pub(2)),boundTo(3,identityX));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityX)));
    }
    @Test void afterTheAdditionTheResendIsDuplicateAndStageTwoUsesTheNormalRule() {
        var inner=addition(kept(1),kept(2),boundTo(3,identityX));
        var held=latestAdmins(inner,1,0);
        assertTrue(state.acceptAdministrators(inner,v->fail()));
        expect(DUPLICATE,verifier.judgeStore(held,held,memberOf(identityX)));
        // 種類 5 は種類 2 を受け入れたあとに届いても通る。
        // Kind 5 also passes when it arrives after kind 2 was accepted.
        expect(ACCEPTED,verifier.judgeStore(history(inner,1,0),null,memberOf(identityX)));
        // 段階 2: 新しい鍵が自分の身元から、戻した鍵を外す次の版を出す。
        // Stage 2: the new key publishes, from its own identity, the next version that removes the restored key.
        var stageTwo=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(kept(2),kept(3)),secret(3));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(stageTwo,3,1),null,memberOf(identityX)));
        assertTrue(state.acceptAdministrators(stageTwo,v->fail()));
        // 段階 2 のあとは、戻した鍵が署名した次の版（N+3 の位置）は鎖につながらず、STORE も断る。同じ版 N+2 の勝ち直しは別の試験で固定する。
        // After stage 2, the next version signed by the restored key (at the N+3 position) does not chain and its STORE is refused. Same-version win-back at N+2 is pinned by another test.
        var late=AdminRecords.administrators(GROUP,3,NOW,java.util.List.of(kept(2),kept(3),boundTo(4,identityY)),secret(1));
        expect(INVALID,verifier.judgeStore(latestAdmins(late,1,2),null,memberOf(identityY)));
    }
    /**
     * 同じ N から戻した鍵で作った別の N+1（戻した鍵の秘密を持つ別の者の置き換え）は、段階 2 までは、順位で勝てば受ける（04 §8.1 に書いた残りの危険）。
     * <p>
     * Another N+1 made from the same N with the restored key (a replacement by someone else holding the restored secret) is accepted until stage 2 if it wins on rank (the remaining risk written in 04 §8.1).
     */
    @Test void aCompetingAdditionFromTheSameVersionWinsOnlyByRankUntilStageTwo() {
        assertTrue(state.acceptAdministrators(addition(kept(1),kept(2),boundTo(3,identityX)),v->fail()));
        var later=addition(1,NOW+1,kept(1),kept(2),boundTo(4,identityY));
        var earlier=addition(1,NOW-1,kept(1),kept(2),boundTo(4,identityY));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(later,1,0),null,memberOf(identityY)));
        expect(OLD,verifier.judgeStore(latestAdmins(earlier,1,0),null,memberOf(identityY)));
        // 送り手が足した鍵の BOUND 先でなければ、順位にかかわらず断る。
        // If the sender is not the added key's BOUND member, it is refused regardless of rank.
        expect(INVALID,verifier.judgeStore(latestAdmins(later,1,0),null,memberOf(identityX)));
    }
    /**
     * 戻し先は、戻した鍵が署名した失効の一覧（種類 3）を STORE できない（例外は種類 2・5 の「足すだけ」の形に限る）。
     * <p>
     * The restoring device cannot STORE a revocation list (kind 3) signed by the restored key (the exception is limited to the "add only" shape of kinds 2 and 5).
     */
    @Test void theRestoringDeviceCannotStoreRevocationsSignedByTheRestoredKey() {
        assertTrue(state.acceptAdministrators(addition(kept(1),kept(2),boundTo(3,identityX)),v->fail()));
        var revocations=latestRevocations(revocationList(1,NOW,1,2),1,1);
        expect(INVALID,verifier.judgeStore(revocations,null,memberOf(identityX)));
        expect(ACCEPTED,verifier.judgeStore(revocations,null,memberOf(identityOf(1))));
    }
    /**
     * 別の管理者 2 が、なくした A（管理者 1）を版 1 で外したあと、A の秘密を持つメンバー Y が「版 0 の対応すべて＋Y の新しい鍵」の版 1' を
     * あとの署名時刻で作っても、Y のセッションからの STORE は断る（例外は、A が受け手の手元の最新の一覧に載るときだけ）。
     * FIND の判定と一覧の受け入れは、前からある同版の勝ち直しの決まりで通る（送り手の身元を見ないため）。
     * <p>
     * After another administrator 2 removes the lost A (administrator 1) at version 1, a member Y holding A's secret may build version 1'
     * as "every binding of version 0 plus Y's new key" with a later signing time, but a STORE from Y's session is refused (the exception applies only
     * while A is in the receiver's latest list). The FIND verdict and list acceptance pass under the existing same-version win-back rule (they do not look at the sender's identity).
     */
    @Test void aRestoredKeyRemovedByAnotherAdministratorCannotStoreAnAdditionThatWinsBack() {
        var before=state.administratorsAt(0);
        assertTrue(state.acceptAdministrators(AdminRecords.administrators(GROUP,1,NOW-1000,java.util.List.of(before.binding(pub(2))),secret(2)),v->fail()));
        var inner=addition(1,NOW+1,before.binding(pub(1)),before.binding(pub(2)),boundTo(4,identityY));
        assertTrue(state.continuesChain(inner));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityY)));
        expect(INVALID,verifier.judgeStore(history(inner,1,0),null,memberOf(identityY)));
        // 送り手の身元を見ない道は、前からある勝ち直しの決まりで通る。
        // Paths that do not look at the sender's identity pass under the existing win-back rule.
        expect(ACCEPTED,judge(latestAdmins(inner,1,0),null));
        // A の元の持ち主からの STORE は、直前の版の A の BOUND の対応で照合する前からの決まりで受ける。
        // A STORE from A's original owner is accepted under the existing rule that matches A's BOUND binding in the previous version.
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityOf(1))));
    }
    /**
     * 段階 2 の版 2 で戻した鍵 A（管理者 1）が外れたあと、A の秘密を持つメンバー Y が「版 1 の対応すべて＋Y の新しい鍵」の版 2' を
     * あとの署名時刻で作っても、Y のセッションからの STORE は断る。ただし FIND の判定と一覧の受け入れは、版 3 が出るまで同版の勝ち直しで通る（04 §8.1 の残りの危険）。
     * <p>
     * After stage 2 removes the restored key A (administrator 1) at version 2, a member Y holding A's secret may build version 2' as "every binding of version 1 plus Y's new key"
     * with a later signing time, but a STORE from Y's session is refused. The FIND verdict and list acceptance, however, pass by same-version win-back until version 3 is published (the remaining risk in 04 §8.1).
     */
    @Test void afterStageTwoTheRestoredKeyCannotStoreButCanStillWinTheSameVersionBack() {
        var stageOne=addition(kept(1),kept(2),boundTo(3,identityX));
        assertTrue(state.acceptAdministrators(stageOne,v->fail()));
        var stageTwo=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(kept(2),kept(3)),secret(3));
        assertTrue(state.acceptAdministrators(stageTwo,v->fail()));
        var inner=AdminRecords.administrators(GROUP,2,NOW+1,java.util.List.of(stageOne.binding(pub(1)),stageOne.binding(pub(2)),
                stageOne.binding(pub(3)),boundTo(4,identityY)),secret(1));
        assertTrue(state.continuesChain(inner));
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,1),null,memberOf(identityY)));
        expect(INVALID,verifier.judgeStore(history(inner,1,1),null,memberOf(identityY)));
        // 送り手の身元を見ない FIND の判定と一覧の受け入れは、A を含む版 2' を受ける（コードは変えていない。対策は利用者が決める）。
        // The FIND verdict and list acceptance, which do not look at the sender's identity, accept version 2' that contains A (the code is unchanged; the user decides on a countermeasure).
        expect(ACCEPTED,judge(latestAdmins(inner,1,1),null));
        assertTrue(state.acceptAdministrators(inner,v->fail()));
        assertTrue(state.administrators().hasEntry(pub(1)));
    }
    /**
     * N+3（対応を変えずに版だけを進めた次の版）を受けたあとは、戻した鍵 A が署名した同じ版の N+2' を、FIND の判定・STORE・一覧の受け入れのどれでも断り、
     * A が署名した N+3' も鎖につながらない（04 §8.1 の窓を閉じること。勝ち直しの決まりは変えていない）。
     * <p>
     * After N+3 (the next version that only advances the version without changing bindings) is accepted, a same-version N+2' signed by the restored key A is refused by the FIND verdict, STORE and list acceptance alike,
     * and an N+3' signed by A does not chain either (closing the window in 04 §8.1; the win-back rule is unchanged).
     */
    @Test void afterNPlusThreeTheRestoredKeyCannotWinBack() {
        var stageOne=addition(kept(1),kept(2),boundTo(3,identityX));
        assertTrue(state.acceptAdministrators(stageOne,v->fail()));
        var stageTwo=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(kept(2),kept(3)),secret(3));
        assertTrue(state.acceptAdministrators(stageTwo,v->fail()));
        // N+3: 新しい鍵が、対応を変えずに版だけを進める。
        // N+3: the new key only advances the version without changing bindings.
        var stageThree=AdminRecords.administrators(GROUP,3,NOW,java.util.List.of(kept(2),kept(3)),secret(3));
        assertTrue(state.acceptAdministrators(stageThree,v->fail()));
        // A が署名した N+2'（種類 2・5）は、古い版なので判定でも STORE でも受け入れでも通らない。
        // N+2' signed by A (kinds 2 and 5) is an old version and passes neither the verdict, STORE nor acceptance.
        var winBack=AdminRecords.administrators(GROUP,2,NOW+1,java.util.List.of(stageOne.binding(pub(1)),stageOne.binding(pub(2)),
                stageOne.binding(pub(3)),boundTo(4,identityY)),secret(1));
        assertNotEquals(ACCEPTED,judge(latestAdmins(winBack,1,1),null).status());
        assertNotEquals(ACCEPTED,judge(history(winBack,1,1),null).status());
        assertNotEquals(ACCEPTED,verifier.judgeStore(latestAdmins(winBack,1,1),null,memberOf(identityY)).status());
        assertFalse(state.acceptAdministrators(winBack,v->fail()));
        // A が署名した N+3' は、A が N+2 に無いので鎖が切れる。
        // N+3' signed by A breaks the chain because A is not in N+2.
        var nextByA=AdminRecords.administrators(GROUP,3,NOW+1,java.util.List.of(stageOne.binding(pub(1)),kept(2),kept(3)),secret(1));
        assertFalse(state.continuesChain(nextByA));
        assertNotEquals(ACCEPTED,judge(latestAdmins(nextByA,1,2),null).status());
        assertThrows(SecurityException.class,()->state.acceptAdministrators(nextByA,v->fail()));
        assertEquals(3,state.administrators().version());
        assertFalse(state.administrators().hasEntry(pub(1)));
    }
    /**
     * N+3 より先に N+2' を受けた端末（N+2 の位置に A を含む版がある）: 新しい鍵の N+3 はつながって受けるので、N+3 が届けばそろう。
     * ただし同じ端末では、A が署名した N+3' も鎖につながる（勝ち直しの決まりは変えていない。04 §8.1 の残りの危険。今の動きとして固定する）。
     * <p>
     * A device that accepted N+2' before N+3 (its N+2 slot holds a version containing A): the new key's N+3 chains and is accepted, so the device converges once N+3 arrives.
     * On the same device, however, an N+3' signed by A also chains (the win-back rule is unchanged; the remaining risk in 04 §8.1, pinned as the current behaviour).
     */
    @Test void aDeviceThatTookNPlusTwoPrimeStillConvergesOnNPlusThree() {
        var stageOne=addition(kept(1),kept(2),boundTo(3,identityX));
        assertTrue(state.acceptAdministrators(stageOne,v->fail()));
        var stageTwo=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(kept(2),kept(3)),secret(3));
        var winBack=AdminRecords.administrators(GROUP,2,NOW+1,java.util.List.of(stageOne.binding(pub(1)),stageOne.binding(pub(2)),
                stageOne.binding(pub(3)),boundTo(4,identityY)),secret(1));
        assertTrue(state.acceptAdministrators(stageTwo,v->fail()));
        assertTrue(state.acceptAdministrators(winBack,v->fail()));
        var nextByA=AdminRecords.administrators(GROUP,3,NOW+1,java.util.List.of(stageOne.binding(pub(1)),kept(2),kept(3)),secret(1));
        assertTrue(state.continuesChain(nextByA));
        var stageThree=AdminRecords.administrators(GROUP,3,NOW,java.util.List.of(stageTwo.binding(pub(2)),stageTwo.binding(pub(3))),secret(3));
        assertTrue(state.acceptAdministrators(stageThree,v->fail()));
        assertFalse(state.administrators().hasEntry(pub(1)));
    }
    /**
     * 必修 1 の直しの前後で変わらないこと: 手元が N の端末・N+1 の端末への再送・同じ N からの競合の N+1。
     * <p>
     * What stays the same across the fix: a device at N, a resend to a device at N+1, and a competing N+1 from the same N.
     */
    @Test void theRegularStageOneStillPassesAtNAndAtNPlusOne() {
        var inner=addition(kept(1),kept(2),boundTo(3,identityX));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityX)));
        assertTrue(state.acceptAdministrators(inner,v->fail()));
        // 手元が N+1 で、記録をまだ持たない端末への再送。
        // A resend to a device at N+1 that does not hold the record yet.
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,0),null,memberOf(identityX)));
        var competing=addition(1,NOW+1,state.administratorsAt(0).binding(pub(1)),state.administratorsAt(0).binding(pub(2)),boundTo(4,identityY));
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(competing,1,0),null,memberOf(identityY)));
    }
    @Test void anAdditionNamingAnotherVersionOrDigestIsRefused() {
        advance(1,1,1,2);
        var base=state.administrators();
        var inner=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(base.binding(pub(1)),base.binding(pub(2)),boundTo(3,identityX)),secret(1));
        byte[] x=memberOf(identityX);
        expect(ACCEPTED,verifier.judgeStore(latestAdmins(inner,1,1),null,x));
        // 外側が N 以外（版 0）を名指す。
        // The outer layer names a version other than N (version 0).
        expect(INVALID,verifier.judgeStore(latestAdmins(inner,1,0),null,x));
        // digest が違う。
        // The digest differs.
        expect(INVALID,verifier.judgeStore(ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),inner,1,1,digest(9),NOW,null),null,x));
        // 名指した版が手元の履歴に無い（先の版）。今までどおり保留にする。
        // The named version is not in the local history (a later version). It is deferred as before.
        expect(NEEDS_VERSION,verifier.judgeStore(ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),inner,1,5,digest(9),NOW,null),null,x));
    }
    /**
     * 送り手がすでに別の鍵で BOUND の管理者なら、その送り手に新しい鍵を足す一覧は、1 つの身元に 2 つの鍵を結ぶので、一覧として作れない（記録の決まりで断る）。
     * <p>
     * When the sender is already a BOUND administrator under another key, a list adding a new key for that sender binds two keys to one identity, so it cannot be built as a list (refused by the record rules).
     */
    @Test void aSenderWhoIsAlreadyABoundAdministratorCannotBeAddedAgain() {
        assertThrows(IllegalArgumentException.class,()->addition(kept(1),kept(2),boundTo(3,identityOf(2))));
    }
    @Test void anExpiredOuterAdditionIsRefused() {
        var inner=addition(kept(1),kept(2),boundTo(3,identityX));
        expect(INVALID,verifier.judgeStore(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW-DAY),null,memberOf(identityX)));
        expect(ACCEPTED,verifier.judgeStore(record(DhtKeys.LATEST_ADMINS,inner,1,1,0,NOW-DAY+1),null,memberOf(identityX)));
    }
    /**
     * 保留（NEEDS_VERSION）から戻ったときも、例外は今の最新の一覧で判定し直す。名指した版で A が外れていれば断る。
     * <p>
     * After returning from NEEDS_VERSION, the exception is judged again against the current latest list. If A was removed in the named version, it is refused.
     */
    @Test void aDeferredAdditionIsJudgedAgainAfterTheMissingVersionArrives() {
        byte[] x=memberOf(identityX);
        var v0=state.administrators();
        var kept=AdminRecords.administrators(GROUP,1,NOW-1000,java.util.List.of(v0.binding(pub(1)),v0.binding(pub(2))),secret(2));
        var addition=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(v0.binding(pub(1)),v0.binding(pub(2)),boundTo(3,identityX)),secret(1));
        var deferred=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),addition,1,1,Crypto.blake2s(kept.signedBytes()),NOW,null);
        var verdict=verifier.judgeStore(deferred,null,x);
        expect(NEEDS_VERSION,verdict);assertEquals(1,verdict.neededVersion());
        assertTrue(state.acceptAdministrators(kept,v->fail()));
        expect(ACCEPTED,verifier.judgeStore(deferred,null,x));
        expect(INVALID,verifier.judgeStore(deferred,null,memberOf(identityY)));
    }
    @Test void aDeferredAdditionWhoseNamedVersionRemovedTheSignerIsRefused() {
        var v0=state.administrators();
        var removal=AdminRecords.administrators(GROUP,1,NOW-1000,java.util.List.of(v0.binding(pub(2))),secret(2));
        var addition=AdminRecords.administrators(GROUP,2,NOW,java.util.List.of(v0.binding(pub(1)),v0.binding(pub(2)),boundTo(3,identityX)),secret(1));
        var deferred=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),addition,1,1,Crypto.blake2s(removal.signedBytes()),NOW,null);
        expect(NEEDS_VERSION,verifier.judgeStore(deferred,null,memberOf(identityX)));
        assertTrue(state.acceptAdministrators(removal,v->fail()));
        expect(INVALID,verifier.judgeStore(deferred,null,memberOf(identityX)));
    }

    // ---- 対応しない種類 / unsupported kinds ----
    @Test void thisSliceDoesNotJudgeKeyKinds() {
        var announcement=ManagedDhtRecordTest.wrapped(1,NOW,DhtIdTest.id(55).bytes());
        var record=ManagedDhtRecord.issue(DhtKeys.WRAPPED_KEY,GROUP,secret(1),announcement,1,0,digestAt(0),NOW,ManagedDhtRecordTest.certificate());
        expect(INVALID,judge(record,null));
    }
    @Test void aRevocationFromANewAdministratorWaitsForItsMissingList() {
        var next=list(1,NOW-100,1,1,2,3);
        var candidate=ManagedDhtRecord.issue(DhtKeys.LATEST_REVOCATIONS,GROUP,secret(3),revocationList(1,NOW,3,1),1,1,Crypto.blake2s(next.signedBytes()),NOW,null);
        expect(NEEDS_VERSION,judge(ManagedDhtRecord.verifyStructure(candidate.encode(),GROUP),null));
        assertTrue(state.acceptAdministrators(next,v->fail()));expect(ACCEPTED,judge(candidate,null));
    }

    @Test void consecutiveAdministratorVersionsResolveInOneRetry() {
        var one=list(1,NOW-100,1,1,2);
        var two=list(2,NOW,1,1,2);
        var first=latestAdmins(one,1,0);
        var second=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,GROUP,secret(1),two,1,1,Crypto.blake2s(one.signedBytes()),NOW,null);
        var pending=new ManagedPending(clock);
        for(var r:java.util.List.of(first,second))assertTrue(pending.offer(r,ManagedVerdict.needsVersion(1)));
        var held=new java.util.HashMap<DhtId,ManagedDhtRecord>();
        var checked=pending.retry(verifier,held::get,result->{
            assertTrue(state.acceptAdministrators(result.record().inner(),v->fail()));
            held.put(result.record().key(),result.record());
        });
        assertEquals(java.util.List.of(first,second),checked.stream().map(ManagedPending.Checked::record).toList());
        assertTrue(checked.stream().allMatch(r->r.verdict().status()==ACCEPTED));
        assertEquals(2,state.administrators().version());assertEquals(0,pending.size());assertEquals(0,pending.bytes());
    }
}
