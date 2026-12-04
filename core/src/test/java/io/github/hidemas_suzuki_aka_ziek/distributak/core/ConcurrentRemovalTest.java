// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 2 人の管理者が同じ版で別々に鍵を外し、それぞれが N+3 の決まりで自分の枝にすぐ次の版を出したときのそろい方（04 §4.5。2026-12-05 の利用者の決定: 受け入れて文書と試験で固定する）。
 * 古い版は断るので枝を戻る道は無く、相手の枝の次の版を受けるかは、自分の枝の直前の版に対する鎖の検査（{@code checkChain}）で決まる。勝ち直しの決まりと鎖の検査は変えない。
 * <p>
 * How two administrators converge when each removes a key separately at the same version and, by the N+3 rule, immediately publishes the next version on its own branch
 * (04 §4.5, the user's decision of 2026-12-05: accept it and pin it in the documents and tests). Older versions are refused, so there is no way back along a branch;
 * whether the next version of the other branch is accepted is decided by the chain check ({@code checkChain}) against the directly preceding version of one's own branch.
 * The win-back rule and the chain check are unchanged.
 */
class ConcurrentRemovalTest {
    final byte[] group=new byte[32],a1=AdminRecordsTest.key(1),a2=AdminRecordsTest.key(2),k=AdminRecordsTest.key(3),u=AdminRecordsTest.key(4);
    AdminBinding bound(byte[] secret,int person){
        var proof=AdminControl.keyProof(group,new byte[16],0,AdminRecordsTest.key(person),secret);
        return AdminBinding.bound(proof.administratorKey(),proof.memberId(),proof.encode());
    }
    AdminState state(AdminRecords.Record first){
        var state=new AdminState(group,Crypto.ed25519Public(a1),java.time.Clock.systemUTC(),new InMemoryAdminRecordStore());
        state.bootstrap(first,AdminRecords.signAnchor(first,a1));state.acceptRevocations(AdminRecords.initialRevocations(group,100,a1));return state;
    }
    AdminRecords.Record list(long version,long signedAt,List<AdminBinding> bindings,byte[] signer){
        return AdminRecords.administrators(group,version,signedAt,bindings,signer);
    }

    /**
     * (i) A1 が A2 を外し、A2 は同時に K を外した。外した側（A1）は A2 の枝を必ず断る。A2 は、A1 の次の版が順位で勝つときだけ受け、
     * 負けるときは分かれたままになる。A1 がもう 1 つ版を出すと、A2 も受けてそろう（A2 は外れ、A2 が外した K は戻る）。
     * <p>
     * (i) A1 removes A2 while A2 removes K at the same time. The remover (A1) always refuses A2's branch. A2 accepts A1's next version only when it wins the ranking;
     * when it loses, they stay split. Once A1 publishes one more version, A2 accepts it as well and they converge (A2 is removed and K, which A2 removed, comes back).
     */
    @Test void removerOfTheOtherAlwaysRefusesAndTheOtherFollowsOneVersionLater(){
        var b1=bound(a1,11);var b2=bound(a2,12);var bk=bound(k,13);
        var zero=list(0,100,List.of(b1,b2,bk),a1);
        var one=state(zero);var two=state(zero);
        // それぞれの枝: 外した版（N+1）と、決まりですぐ出す次の版（N+2。この試験の「N+3」に当たる）。
        // Each branch: the removal version (N+1) and the next version published right away by rule (N+2, the "N+3" of this test).
        var removeA2=list(1,101,List.of(b1,bk),a1);var nextA1=list(2,102,List.of(b1,bk),a1);
        var removeK=list(1,101,List.of(b1,b2),a2);var nextA2=list(2,103,List.of(b1,b2),a2);
        assertTrue(one.acceptAdministrators(removeA2,v->fail()));assertTrue(one.acceptAdministrators(nextA1,v->fail()));
        assertTrue(two.acceptAdministrators(removeK,v->fail()));assertTrue(two.acceptAdministrators(nextA2,v->fail()));
        // A1: 古い版は断る。同じ版で順位が上でも、直前の版に A2 が居ないので鎖が切れる。
        // A1: the older version is refused. Even when it ranks higher at the same version, A2 is missing from the preceding version, so the chain breaks.
        assertFalse(one.acceptAdministrators(removeK,v->fail()));
        assertThrows(AdminState.ChainDisconnectedException.class,()->one.acceptAdministrators(nextA2,v->fail()));
        // A2: A1 の次の版が順位で負けるときは断り、分かれたまま。
        // A2: when A1's next version loses the ranking, it is refused and they stay split.
        assertFalse(two.acceptAdministrators(nextA1,v->fail()));
        assertArrayEquals(nextA2.encode(),two.administrators().encode());
        // A1 の次の版が順位で勝つなら、A2 はすぐ受ける（同じ版の勝ち直し）。
        // If A1's next version wins the ranking, A2 accepts it right away (same-version win-back).
        var winning=two.fork();var laterA1=list(2,104,List.of(b1,bk),a1);
        assertTrue(winning.acceptAdministrators(laterA1,v->fail()));assertFalse(winning.administrators().hasEntry(Crypto.ed25519Public(a2)));
        // A2 がもう 1 つ版を出しても、A1 は断る。A1 がもう 1 つ版を出すと、A2 は受けてそろう。
        // Even if A2 publishes one more version, A1 refuses it. Once A1 publishes one more version, A2 accepts it and they converge.
        var moreA2=list(3,105,List.of(b1,b2),a2);
        assertThrows(AdminState.ChainDisconnectedException.class,()->one.acceptAdministrators(moreA2,v->fail()));
        var moreA1=list(3,105,List.of(b1,bk),a1);
        assertTrue(one.acceptAdministrators(moreA1,v->fail()));assertTrue(two.acceptAdministrators(moreA1,v->fail()));
        assertArrayEquals(one.administrators().encode(),two.administrators().encode());
        assertFalse(two.administrators().hasEntry(Crypto.ed25519Public(a2)));assertTrue(two.administrators().hasEntry(Crypto.ed25519Public(k)));
    }

    /**
     * (ii) A1 が K を外し、A2 は同時に UNKNOWN の U を外した。A1 の次の版は U の対応を運ぶので、A2 は「新しい管理者には所持証明が必要です」で断り続ける
     * （A1 がもう 1 つ版を出しても同じ）。A1 は、A2 の次の版が順位で勝てばすぐ受け、負けても A2 がもう 1 つ版を出せば受けてそろう（A1 が外した K は戻る）。
     * <p>
     * (ii) A1 removes K while A2 removes the UNKNOWN U at the same time. A1's next version carries U's binding, so A2 keeps refusing it with "a new administrator needs a possession proof"
     * (the same even after A1 publishes one more version). A1 accepts A2's next version right away if it wins the ranking; if it loses, A1 accepts once A2 publishes one more version, and they converge (K, which A1 removed, comes back).
     */
    @Test void branchCarryingTheRemovedUnknownIsRefusedAndTheOtherBranchWinsOneVersionLater(){
        var b1=bound(a1,11);var b2=bound(a2,12);var bk=bound(k,13);var bu=AdminBinding.unknown(Crypto.ed25519Public(u));
        var zero=list(0,100,List.of(b1,b2,bk,bu),a1);
        var one=state(zero);var two=state(zero);
        var removeK=list(1,101,List.of(b1,b2,bu),a1);var nextA1=list(2,103,List.of(b1,b2,bu),a1);
        var removeU=list(1,101,List.of(b1,b2,bk),a2);var nextA2=list(2,102,List.of(b1,b2,bk),a2);
        assertTrue(one.acceptAdministrators(removeK,v->fail()));assertTrue(one.acceptAdministrators(nextA1,v->fail()));
        assertTrue(two.acceptAdministrators(removeU,v->fail()));assertTrue(two.acceptAdministrators(nextA2,v->fail()));
        // A2: A1 の次の版は順位で勝っても、U が直前の版に無い UNKNOWN なので断る。もう 1 つ版を出しても同じ。
        // A2: even though A1's next version wins the ranking, U is UNKNOWN and absent from the preceding version, so it is refused. The same after one more version.
        var refused=assertThrows(SecurityException.class,()->two.acceptAdministrators(nextA1,v->fail()));
        assertEquals("新しい管理者には所持証明が必要です",refused.getMessage());
        var moreA1=list(3,104,List.of(b1,b2,bu),a1);
        assertThrows(SecurityException.class,()->two.acceptAdministrators(moreA1,v->fail()));
        assertArrayEquals(nextA2.encode(),two.administrators().encode());
        // A1: A2 の次の版が順位で負けると断り、分かれたまま。勝つならすぐ受ける。
        // A1: when A2's next version loses the ranking it is refused and they stay split. If it wins, A1 accepts right away.
        assertFalse(one.acceptAdministrators(nextA2,v->fail()));
        var winning=one.fork();var laterA2=list(2,105,List.of(b1,b2,bk),a2);
        assertTrue(winning.acceptAdministrators(laterA2,v->fail()));
        // A2 がもう 1 つ版を出すと、A1 は受けてそろう（A1 は moreA1 を出す前の状態で受ける）。
        // Once A2 publishes one more version, A1 accepts it and they converge (A1 receives it before publishing moreA1).
        var moreA2=list(3,104,List.of(b1,b2,bk),a2);
        assertTrue(one.acceptAdministrators(moreA2,v->fail()));assertTrue(two.acceptAdministrators(moreA2,v->fail()));
        assertArrayEquals(one.administrators().encode(),two.administrators().encode());
        assertTrue(one.administrators().hasEntry(Crypto.ed25519Public(k)));assertFalse(one.administrators().hasEntry(Crypto.ed25519Public(u)));
    }
}
