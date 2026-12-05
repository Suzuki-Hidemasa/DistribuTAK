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
}
