// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core.dht;

import java.util.List;
import org.junit.jupiter.api.Test;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtLookupConnectingTest.CONNECT;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtLookupConnectingTest.contacts;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtPlanBTest.bytes;
import static io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.DhtRoutingTableTest.contact;
import static org.junit.jupiter.api.Assertions.*;

/**
 * DTAK-16（利用者の決定 2026-12-05）: FIND_VALUE で値を受けたあとも、値を返した相手より目標に近い、まだ聞いていない候補に聞き切り、
 * その中で版が一番新しい値を選ぶ。遠い相手に残った古い版の写しで探索を終えないため。
 * <p>
 * DTAK-16 (user decision 2026-12-05): after FIND_VALUE receives a value, it still asks every not-yet-asked candidate closer to the target
 * than the peer that returned the value, and picks the newest version among them, so that a stale copy left on a far peer does not end the lookup.
 */
class DhtValueCloserTest {
    static final DhtId TARGET=DhtPlanBTest.TARGET;
    static long findValues(DhtPlanBTest.P p) {
        return p.script.sent.stream().filter(sent->sent.request().operation()==DhtTransport.Operation.FIND_VALUE).count();
    }
    /**
     * 決まった相手へ送った FIND_VALUE の番号。無ければ -1。
     * <p>
     * The index of the FIND_VALUE sent to the given peer, or -1 if there is none.
     */
    static int findValueTo(DhtPlanBTest.P p,int peer) {
        for(int i=0;i<p.script.sent.size();i++) {
            var sent=p.script.sent.get(i);
            if(sent.request().operation()==DhtTransport.Operation.FIND_VALUE&&sent.destination().equals(DhtIdTest.id(peer))) {
                return i;
            }
        }
        return -1;
    }
    static int lastFindValue(DhtPlanBTest.P p) {
        for(int i=p.script.sent.size()-1;i>=0;i--) {
            if(p.script.sent.get(i).request().operation()==DhtTransport.Operation.FIND_VALUE) {
                return i;
            }
        }
        throw new AssertionError("FIND_VALUE がありません");
    }

    // 遠い相手が古い版を先に返し、近い相手が新しい版を持つ。新しい版を返す。
    // A far peer returns an old version first and a closer peer holds the new one; the new version is returned.
    @Test void aNewerValueOnACloserPeerWinsOverAnOlderValueOnAFartherPeer() {
        var p=new DhtPlanBTest.P();p.seed(1,2,3);var lookup=p.node.findValue(TARGET);p.node.poll();
        assertEquals(3,p.script.sent.size());
        p.reply(1,List.of(),bytes(1,1));
        p.reply(0,contacts(0x8010,0x8011),null);
        p.reply(2,List.of(),null);
        assertFalse(lookup.done(),"値を返した相手より近い候補が残る間は終えない");
        p.node.poll();
        assertEquals(5,p.script.sent.size(),"近い 2 台に聞く");
        p.reply(3,List.of(),bytes(5,1));
        p.reply(4,List.of(),null);
        assertTrue(lookup.done());
        assertEquals(DhtNode.Stop.COMPLETE,lookup.result().stop());
        assertEquals(new DhtPlanBTest.Val(5,1),lookup.result().value().orElseThrow());
        assertEquals(5,lookup.result().queried());assertEquals(5,lookup.result().responded());
    }
    // 近い相手の値が検査に落ちたら選ばない（遠い相手の値を返す）。
    // A value from a closer peer that fails verification is not chosen; the far peer's value is returned.
    @Test void aCloserValueThatFailsVerificationIsNotChosen() {
        var p=new DhtPlanBTest.P();p.expired.add(5);p.seed(1,2);var lookup=p.node.findValue(TARGET);p.node.poll();
        p.reply(1,List.of(),bytes(1,1));
        p.reply(0,contacts(0x8010,0x8010),null);
        p.node.poll();assertEquals(3,p.script.sent.size());
        p.reply(2,List.of(),bytes(5,1));
        assertTrue(lookup.done());
        assertEquals(new DhtPlanBTest.Val(1,1),lookup.result().value().orElseThrow());
    }
    // 値を返した相手より遠い候補には聞かない。
    // Candidates farther than the peer that returned the value are not asked.
    @Test void candidatesFartherThanTheValueHolderAreNotAsked() {
        var p=new DhtPlanBTest.P();p.seed(1,2,3,4,5,6,7,8);var lookup=p.node.findValue(TARGET);p.node.poll();
        p.reply(1,List.of(),bytes(3,1));
        p.reply(0,List.of(),null);p.reply(2,List.of(),null);
        assertTrue(lookup.done(),"近い候補がもう無いのでその場で終わる");
        p.node.poll();
        assertEquals(3,p.script.sent.size());
        assertEquals(new DhtPlanBTest.Val(3,1),lookup.result().value().orElseThrow());
    }
    // 近いつなぎ中の相手は手放さずに待ち、遠いつなぎ中の相手は手放す。近い相手が 90 秒でつながらなければ終える。
    // A closer connecting peer is kept and waited for, a farther one is released; if the closer one does not connect within 90 s the lookup ends.
    @Test void aCloserConnectingPeerIsKeptAndAFartherOneIsReleased() {
        var p=new DhtPlanBTest.P();p.script.set(0x8010,DhtTransport.Readiness.CONNECTING);p.script.set(4,DhtTransport.Readiness.CONNECTING);
        p.seed(1,2,4);var lookup=p.node.findValue(TARGET);p.node.poll();
        assertEquals(2,p.script.sent.size());
        p.reply(0,List.of(contact(0x8010)),null);
        p.node.poll();
        assertTrue(p.node.isReferenced(DhtIdTest.id(0x8010)));
        p.reply(1,List.of(),bytes(2,1));
        assertEquals(1,p.node.connectingReleased(),"遠い 4 だけを手放す");
        assertFalse(p.node.isReferenced(DhtIdTest.id(4)));
        assertTrue(p.node.isReferenced(DhtIdTest.id(0x8010)),"近い相手は待つ");
        assertFalse(lookup.done());
        p.nanos.set(CONNECT);p.node.poll();
        assertTrue(lookup.done());assertEquals(DhtNode.Stop.COMPLETE,lookup.result().stop());
        assertEquals(new DhtPlanBTest.Val(2,1),lookup.result().value().orElseThrow());
        assertEquals(1,p.node.connectingTimedOut());
    }
    // 近い相手が BUSY と答えても、ほかに待つ物が無ければ待たずに終える（答えない相手として扱う）。
    // If a closer peer answers BUSY and nothing else is pending, the lookup ends without waiting (treated as not answering).
    @Test void aCloserBusyPeerDoesNotHoldTheLookup() {
        var p=new DhtPlanBTest.P();p.script.set(0x8010,DhtTransport.Readiness.BUSY);
        p.seed(1,2);var lookup=p.node.findValue(TARGET);p.node.poll();
        p.reply(1,List.of(),bytes(2,1));
        p.reply(0,List.of(contact(0x8010)),null);
        assertFalse(lookup.done());
        p.node.poll();
        assertTrue(lookup.done());assertEquals(new DhtPlanBTest.Val(2,1),lookup.result().value().orElseThrow());
        assertEquals(2,p.script.sent.size());
    }
    // 値のあとも、問い合わせの上限（128）で止まり、受けた値を返す。
    // Even after a value, the lookup stops at the query limit (128) and returns the value it received.
    @Test void theQueryLimitStillStopsTheLookupAfterAValue() {
        var p=new DhtPlanBTest.P();p.seed(1,2);var lookup=p.node.findValue(TARGET);p.node.poll();
        p.reply(1,List.of(),bytes(2,1));
        p.reply(0,List.of(contact(0x80FF)),null);
        for(int i=2;i<DhtLimits.MAX_QUERIES;i++) {
            // 経路表の PING も同じ口で送られるので、FIND_VALUE だけを数える。
            // Routing-table PINGs go through the same transport, so count FIND_VALUE only.
            p.node.poll();assertEquals(i+1,findValues(p),"近い相手へ 1 通ずつ");
            p.reply(lastFindValue(p),List.of(contact(0x80FF-(i-1))),null);
        }
        p.node.poll();
        assertTrue(lookup.done());assertEquals(DhtNode.Stop.QUERY_LIMIT,lookup.result().stop());
        assertEquals(DhtLimits.MAX_QUERIES,lookup.result().queried());assertEquals(DhtLimits.MAX_QUERIES,findValues(p));
        assertEquals(new DhtPlanBTest.Val(2,1),lookup.result().value().orElseThrow());
    }
    // 値のあとも、締め切り（120 秒）で止まり、受けた値を返す。
    // Even after a value, the lookup stops at the deadline (120 s) and returns the value it received.
    @Test void theDeadlineStillStopsTheLookupAfterAValue() {
        var p=new DhtPlanBTest.P();p.script.set(0x8010,DhtTransport.Readiness.CONNECTING);
        p.seed(1,2);var lookup=p.node.findValue(TARGET);p.node.poll();
        p.reply(1,List.of(),bytes(2,1));
        p.reply(0,List.of(contact(0x8010)),null);
        p.node.poll();assertFalse(lookup.done());
        p.nanos.set(DhtLimits.LOOKUP_NANOS);p.node.poll();
        assertTrue(lookup.done());assertEquals(DhtNode.Stop.DEADLINE,lookup.result().stop());
        assertEquals(new DhtPlanBTest.Val(2,1),lookup.result().value().orElseThrow());
    }
    // 近い相手が古い版、遠い相手が新しい版を返しても、新しい版を選ぶ。返事の順を 2 通り決めて試す。
    // A closer peer returns an old version and a farther peer a new one; the new version is chosen. Two fixed reply orders are tried.
    @Test void anOlderValueOnACloserPeerDoesNotBeatANewerValueOnAFartherPeer() {
        for(boolean closerFirst:new boolean[]{false,true}) {
            var p=new DhtPlanBTest.P();p.seed(1,2,3);var lookup=p.node.findValue(TARGET);p.node.poll();
            assertEquals(3,p.script.sent.size());
            // 1 が近い 0x8010 を教え、空いた枠で 0x8010 に聞く。
            // Peer 1 introduces the closer 0x8010, and the free slot asks it.
            p.reply(0,List.of(contact(0x8010)),null);
            p.node.poll();
            int closer=findValueTo(p,0x8010);assertEquals(3,closer);
            if(closerFirst) {
                // 近い相手の古い版が先に届き、遠い 2 の新しい版があとで届く。
                // The closer peer's old version arrives first and farther peer 2's new version arrives later.
                p.reply(closer,List.of(),bytes(1,1));
                p.reply(1,List.of(),bytes(5,1));
            } else {
                // 遠い 2 の新しい版が先に届き、近い相手の古い版があとで届く。
                // Farther peer 2's new version arrives first and the closer peer's old version arrives later.
                p.reply(1,List.of(),bytes(5,1));
                p.reply(closer,List.of(),bytes(1,1));
            }
            assertFalse(lookup.done(),"3 の返事待ちが残る");
            p.reply(2,List.of(),null);
            assertTrue(lookup.done());assertEquals(DhtNode.Stop.COMPLETE,lookup.result().stop());
            assertEquals(new DhtPlanBTest.Val(5,1),lookup.result().value().orElseThrow(),"版の新しいほう");
            assertEquals(4,lookup.result().queried());assertEquals(4,lookup.result().responded());
        }
    }
    // 境目が近いほうへ動いたら、新しい境目より遠いつなぎ中を手放し、間の未照会には聞かない（今の動きを固定する）。
    // When the boundary moves closer, connecting peers farther than the new boundary are released and unasked peers in between are not asked (pins the current behaviour).
    @Test void movingTheBoundaryCloserReleasesConnectingPeersInBetweenAndSkipsUnaskedOnes() {
        var p=new DhtPlanBTest.P();
        p.script.set(0x8002,DhtTransport.Readiness.CONNECTING);p.script.set(0x8020,DhtTransport.Readiness.CONNECTING);
        p.seed(1,2);var lookup=p.node.findValue(TARGET);p.node.poll();
        assertEquals(2,p.script.sent.size());
        // 1 が値を返し、境目は 1 になる。2 が近い 4 台を教える。
        // Peer 1 returns a value and becomes the boundary. Peer 2 introduces four closer peers.
        p.reply(0,List.of(),bytes(2,1));
        p.reply(1,List.of(contact(0x8001),contact(0x8002),contact(0x8020),contact(0x8030)),null);
        assertFalse(lookup.done());
        p.node.poll();
        // α（3）の枠は 0x8001（送る）と 0x8002・0x8020（つなぎ中）で埋まり、0x8030 は未照会のまま。
        // The α (3) slots are filled by 0x8001 (sent) and 0x8002 and 0x8020 (connecting), and 0x8030 stays unasked.
        int closest=findValueTo(p,0x8001);assertEquals(2,closest);
        assertTrue(p.node.isReferenced(DhtIdTest.id(0x8002)));assertTrue(p.node.isReferenced(DhtIdTest.id(0x8020)));
        assertFalse(p.script.prepared.contains(DhtIdTest.id(0x8030)));
        assertEquals(0,p.node.connectingReleased());
        // 一番近い 0x8001 が値を返すと、境目が 0x8001 に動き、間のつなぎ中 2 台を手放して、その場で終える。
        // When the closest 0x8001 returns a value, the boundary moves to it, the two connecting peers in between are released, and the lookup ends at once.
        p.reply(closest,List.of(),bytes(3,1));
        assertEquals(2,p.node.connectingReleased());
        assertFalse(p.node.isReferenced(DhtIdTest.id(0x8002)));assertFalse(p.node.isReferenced(DhtIdTest.id(0x8020)));
        assertTrue(lookup.done());assertEquals(DhtNode.Stop.COMPLETE,lookup.result().stop());
        p.node.poll();
        assertFalse(p.script.prepared.contains(DhtIdTest.id(0x8030)),"間の未照会には聞かない");
        assertEquals(-1,findValueTo(p,0x8030));
        assertEquals(new DhtPlanBTest.Val(3,1),lookup.result().value().orElseThrow());
        assertEquals(5,lookup.result().queried());
    }
    // 境目より遠い相手が値を返しても、境目は遠いほうへ戻らない（その間の未照会には聞かない）。
    // A value from a peer farther than the boundary does not move the boundary back out (unasked peers in between stay unasked).
    @Test void aValueFromAFartherPeerDoesNotMoveTheBoundaryBack() {
        var p=new DhtPlanBTest.P();p.seed(1,2,3);var lookup=p.node.findValue(TARGET);p.node.poll();
        assertEquals(3,p.script.sent.size());
        // 1 が 0x8010 と 0x8100 を教え、空いた 1 枠で一番近い 0x8010 に聞く。
        // Peer 1 introduces 0x8010 and 0x8100, and the one free slot asks the closest, 0x8010.
        p.reply(0,List.of(contact(0x8010),contact(0x8100)),null);
        p.node.poll();
        int closer=findValueTo(p,0x8010);assertEquals(3,closer);
        // 0x8010 が値を返し、境目は 0x8010 になる。0x8100 は境目より遠いので聞かない。
        // 0x8010 returns a value and becomes the boundary. 0x8100 is farther than the boundary and is not asked.
        p.reply(closer,List.of(),bytes(1,1));
        // 境目より遠い 3 の値では境目は戻らない。戻れば 0x8100 が聞く先になり、終わらない。
        // Farther peer 3's value does not move the boundary back. If it did, 0x8100 would become a target and the lookup would not end.
        p.reply(2,List.of(),bytes(4,1));
        p.reply(1,List.of(),null);
        assertTrue(lookup.done(),"0x8100 に聞かずに終える");
        p.node.poll();
        assertEquals(-1,findValueTo(p,0x8100));
        assertEquals(new DhtPlanBTest.Val(4,1),lookup.result().value().orElseThrow());
        assertEquals(4,lookup.result().queried());
    }
    // ほかの返事を待っている間に近い相手が BUSY と答えたら、次の poll で聞き直す。
    // A closer peer that answers BUSY while another reply is still pending is asked again on the next poll.
    @Test void aCloserBusyPeerIsAskedAgainWhileAnotherReplyIsPending() {
        var p=new DhtPlanBTest.P();p.script.set(0x8010,DhtTransport.Readiness.BUSY);
        p.seed(1,2,3);var lookup=p.node.findValue(TARGET);p.node.poll();
        assertEquals(3,p.script.sent.size());
        p.reply(1,List.of(contact(0x8010)),null);
        p.reply(0,List.of(),bytes(2,1));
        // 0x8010 は BUSY。3 の返事待ちが残るので終えない。
        // 0x8010 is BUSY. Peer 3's reply is still pending, so the lookup does not end.
        p.node.poll();
        assertFalse(lookup.done());assertEquals(-1,findValueTo(p,0x8010));
        assertEquals(List.of(DhtIdTest.id(0x8010)),p.script.firstBusy);
        // 次の poll で 0x8010 が空き、聞き直す。
        // On the next poll 0x8010 is ready and is asked again.
        p.script.set(0x8010,DhtTransport.Readiness.READY);
        p.node.poll();
        int closer=findValueTo(p,0x8010);assertEquals(3,closer);
        p.reply(2,List.of(),null);assertFalse(lookup.done());
        p.reply(closer,List.of(),bytes(7,1));
        assertTrue(lookup.done());assertEquals(DhtNode.Stop.COMPLETE,lookup.result().stop());
        assertEquals(new DhtPlanBTest.Val(7,1),lookup.result().value().orElseThrow());
        assertEquals(4,lookup.result().queried());
    }
}
