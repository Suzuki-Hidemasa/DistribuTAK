// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.CotRecord;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.CotSync;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncState;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 端末で 1 つの CoT のハブと、全グループで 1 つの柵の試験（DTAK-13 段 3。04 §8.4）。
 * <p>
 * Tests for the device-wide CoT hub and the single fence shared by all groups (DTAK-13 stage 3; 04 §8.4).
 */
public class CotHubTest {
    /**
     * ATAK の口の代わり。柵は本物の CotFence を使い、ハブが渡した和を確かめる。
     * <p>
     * A stand-in for the ATAK port. It uses a real CotFence to check the union the hub passes in.
     */
    static final class Real implements CotPort {
        CotFence fence=new CotFence();
        Listener listener;Consumer<Runnable> guarded;
        Set<String> saved=Set.of();boolean active;int starts,stops,polls,reconnects,captureSavedCalls;
        // 試験で失敗を起こす印。AndroidCotPort.start と同じく、使用中にしたあとで投げる。
        // Flags that make the stub fail in tests. Like AndroidCotPort.start, it throws after becoming active.
        boolean failStartAfterActive,failSaved;
        final List<CotRecord> accepted=new ArrayList<>();
        public String selfUid(){return "self";}
        public void start(Listener listener,Consumer<Runnable> guardedMain){
            if(active)throw new IllegalStateException("同期の口は使用中です");
            this.listener=listener;guarded=guardedMain;active=true;starts++;
            if(failStartAfterActive)throw new IllegalStateException("柵を登録できません");
            fence=new CotFence();fence.saved(saved);fence.begin(0);fence.registered(true,0);listener.captureStarted();
        }
        public void saved(Set<String> received){if(failSaved)throw new IllegalArgumentException("柵の記録が上限です");saved=Set.copyOf(received);fence.saved(saved);}
        public void captureSaved(SyncState state){captureSavedCalls++;}
        public void reconnected(){reconnects++;}
        public void accept(CotRecord record){assertTrue(fence.contains(record.uid()));accepted.add(record);}
        public void debug(){}public void debugFenceOnly(){}public void debugSend(Send method){}
        public boolean ready(){return active&&fence.ready();}public boolean failed(){return active&&fence.failed();}
        public void poll(long nanos){polls++;}
        public String diagnostics(){return "real";}
        public void stop(){active=false;stops++;saved=Set.of();listener=null;}
        boolean blocks(String uid){return active&&fence.consume(uid,false,Set.of());}
    }
    /**
     * 1 つのグループ（LanController）の側の聞き手。
     * <p>
     * The listener on one group's (LanController's) side.
     */
    static final class Group implements CotPort.Listener {
        final List<String> positions=new ArrayList<>(),externals=new ArrayList<>(),failures=new ArrayList<>();
        final Set<String> marked=new HashSet<>();int captureStarts;RuntimeException throwOnPosition,throwOnMarked;
        public void captureStarted(){captureStarts++;}
        public void position(String uid,byte[] xml){if(throwOnPosition!=null)throw throwOnPosition;positions.add(uid);}
        public void external(String uid){externals.add(uid);}
        public boolean externalMarked(String uid){if(throwOnMarked!=null)throw throwOnMarked;return marked.contains(uid);}
        // LanController.runMain と同じく、例外を受け止めてそのグループだけを止める。
        // Like LanController.runMain, it catches exceptions and stops only this group.
        final Consumer<Runnable> guarded=action->{try{action.run();}catch(RuntimeException e){failures.add(e.getMessage());}};
    }
    static CotRecord record(String uid,boolean hide){
        String stale=java.time.Instant.ofEpochMilli(60_000).toString();
        byte[] body=("<event uid=\""+uid+"\" stale=\""+stale+"\"><detail>"+(hide?"<__share scope=\"group\"/>":"")+"</detail></event>").getBytes(StandardCharsets.UTF_8);
        return CotRecord.record(uid,1,new byte[32],60_000,body,0);
    }
    static byte[] xml(String uid,boolean hide){
        return ("<event uid=\""+uid+"\" type=\"a-f-G\"><detail>"+(hide?"<__share scope=\"group\"/>":"")+"</detail></event>").getBytes(StandardCharsets.UTF_8);
    }

    @Test public void singleGroupPassesThroughToTheRealPortAsBefore(){
        var real=new Real();var hub=new CotHub(real);var port=hub.port(0);var group=new Group();
        assertEquals("self",port.selfUid());
        port.saved(Set.of("x"));assertFalse(real.active);
        port.start(group,group.guarded);
        assertEquals(1,real.starts);assertEquals(Set.of("x"),real.saved);assertEquals(1,group.captureStarts);
        assertTrue(port.ready());assertFalse(port.failed());
        real.listener.position("self",xml("self",false));assertEquals(List.of("self"),group.positions);
        real.listener.external("ext");assertEquals(List.of("ext"),group.externals);
        port.accept(record("x",false));assertEquals(1,real.accepted.size());
        port.poll(5);assertEquals(1,real.polls);port.captureSaved(null);assertEquals(1,real.captureSavedCalls);
        port.reconnected();assertEquals(1,real.reconnects);
        assertThrows(IllegalStateException.class,()->port.start(group,group.guarded));
        port.stop();assertFalse(real.active);assertEquals(1,real.stops);assertFalse(port.ready());
        // 止めたあとに同じ口でもう一度始められる（切断と再接続）。
        // The same port can start again after stopping (disconnect and reconnect).
        port.saved(Set.of("x"));port.start(group,group.guarded);assertEquals(2,real.starts);assertEquals(Set.of("x"),real.saved);
    }

    @Test public void ownPositionGoesToEveryGroupButUidsReceivedFromAGroupNeverReachTheOther(){
        // AC#1: グループ A から受けたほかの人の物は、グループ B へ渡さない。
        // AC#1: another person's object received from group A is never passed to group B.
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of("peer-a"));a.start(groupA,groupA.guarded);
        b.saved(Set.of("peer-b"));b.start(groupB,groupB.guarded);
        assertEquals(1,real.starts);
        real.listener.position("self",xml("self",false));
        assertEquals(List.of("self"),groupA.positions);assertEquals(List.of("self"),groupB.positions);
        real.listener.position("peer-a",xml("peer-a",false));real.listener.position("peer-b",xml("peer-b",true));real.listener.position("other",xml("other",false));
        assertEquals(List.of("self"),groupA.positions);assertEquals(List.of("self"),groupB.positions);
        // A から受けた物は、B の外来の印にもしない（B で同じ uid を受けられなくなるため）。
        // Objects received from A are not marked as external in B either (B would otherwise refuse the same uid).
        real.listener.external("peer-a");
        assertTrue(groupA.externals.isEmpty());assertTrue(groupB.externals.isEmpty());
        assertFalse(real.listener.externalMarked("peer-a"));
        groupA.marked.add("peer-a");assertTrue(real.listener.externalMarked("peer-a"));
        real.listener.external("peer-a");assertEquals(List.of("peer-a"),groupA.externals);assertTrue(groupB.externals.isEmpty());
        // どのグループからも受けていない外来は、すべてのグループへ知らせる。
        // External objects received from no group are reported to every group.
        real.listener.external("ext");assertEquals(List.of("peer-a","ext"),groupA.externals);assertEquals(List.of("ext"),groupB.externals);
        // 取り込みは、そのグループが受けた uid だけ。
        // Import only uids that group received.
        b.accept(record("peer-a",false));assertTrue(real.accepted.isEmpty());
        a.accept(record("peer-a",false));assertEquals(1,real.accepted.size());
    }

    @Test public void hideMarkedReceivedObjectsStayInsideTheirGroup(){
        // AC#7（位置の範囲）: hide の印の有無にかかわらず、受けた物は同じグループの中だけ。ATAK からの外への送信は柵で止め、ほかのグループへは渡さない。
        // AC#7 (positions only): received objects, hide-marked or not, stay in the same group. The fence stops ATAK sending them out, and they are not passed to other groups.
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of("hidden","plain"));a.start(groupA,groupA.guarded);b.saved(Set.of());b.start(groupB,groupB.guarded);
        a.accept(record("hidden",true));assertEquals(1,real.accepted.size());
        b.accept(record("hidden",true));assertEquals(1,real.accepted.size());
        assertTrue(real.blocks("hidden"));assertTrue(real.blocks("plain"));assertFalse(real.blocks("self"));
        real.listener.position("hidden",xml("hidden",true));real.listener.position("plain",xml("plain",false));
        assertTrue(groupA.positions.isEmpty());assertTrue(groupB.positions.isEmpty());
    }

    @Test public void fenceIsTheUnionAndErasingAGroupDropsOnlyItsShare(){
        // 9 章の 36: 消去したグループから受けた uid は柵から外す。もう片方も受けていれば残る。
        // Chapter 9 item 36: uids received from an erased group leave the fence; those the other group also received stay.
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of("x","shared"));a.start(groupA,groupA.guarded);
        b.saved(Set.of("shared","y"));b.start(groupB,groupB.guarded);
        assertEquals(Set.of("x","shared","y"),real.saved);
        assertTrue(real.blocks("x"));assertTrue(real.blocks("y"));assertTrue(real.blocks("shared"));
        a.stop();
        assertTrue(real.active);assertEquals(Set.of("shared","y"),real.saved);
        assertFalse(real.blocks("x"));assertTrue(real.blocks("shared"));assertTrue(real.blocks("y"));
        assertFalse(a.ready());assertTrue(b.ready());
        // 止めたグループの遅れた保存は、柵に戻さない。
        // A late save from a stopped group does not return to the fence.
        a.saved(Set.of("x","late"));assertEquals(Set.of("shared","y"),real.saved);
        real.listener.position("self",xml("self",false));assertTrue(groupA.positions.isEmpty());assertEquals(List.of("self"),groupB.positions);
        b.stop();assertFalse(real.active);assertEquals(1,real.stops);
    }

    @Test public void laterGroupJoinsTheRunningPortWithoutRestartingIt(){
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of());a.start(groupA,groupA.guarded);
        b.saved(Set.of("y"));b.start(groupB,groupB.guarded);
        assertEquals(1,real.starts);assertEquals(1,groupA.captureStarts);assertEquals(1,groupB.captureStarts);assertEquals(Set.of("y"),real.saved);
        // 1 つ目が止まって始め直しても、動いている口は始め直さない。
        // Even if the first stops and starts again, the running port is not restarted.
        a.stop();a.saved(Set.of("x"));a.start(groupA,groupA.guarded);
        assertEquals(1,real.starts);assertEquals(0,real.stops);assertEquals(Set.of("x","y"),real.saved);
        // 作った物の捕まえ方の保存は、1 つ目のグループの分だけを渡す（作った物は DTAK-15 のあと）。
        // Only the first group's save is passed for created-object capture (created objects come after DTAK-15).
        b.captureSaved(null);assertEquals(0,real.captureSavedCalls);a.captureSaved(null);assertEquals(1,real.captureSavedCalls);
        a.stop();b.stop();assertFalse(real.active);assertEquals(1,real.stops);
    }

    @Test public void failureInOneGroupsListenerStopsOnlyThatGroupAndPortFailureReachesAll(){
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of());a.start(groupA,groupA.guarded);b.saved(Set.of());b.start(groupB,groupB.guarded);
        groupB.throwOnPosition=new IllegalStateException("b");
        real.listener.position("self",xml("self",false));
        assertEquals(List.of("self"),groupA.positions);assertTrue(groupA.failures.isEmpty());assertEquals(List.of("b"),groupB.failures);
        real.guarded.accept(()->{throw new IllegalStateException("port");});
        assertEquals(List.of("port"),groupA.failures);assertEquals(List.of("b","port"),groupB.failures);
        // 最後のグループが止まったあとの本物の口の失敗は、今までの runMain と同じく ATAK のスレッドへ投げない。
        // A real-port failure after the last group stopped is not thrown into ATAK's thread, as with runMain before.
        var guard=real.guarded;a.stop();b.stop();
        guard.accept(()->{throw new IllegalStateException("late");});
        assertEquals(List.of("port"),groupA.failures);assertEquals(List.of("b","port"),groupB.failures);
    }

    @Test public void eachGroupKeepsItsOwnLimitWhileTheSharedFenceHoldsBoth(){
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        Set<String> first=new HashSet<>(),second=new HashSet<>();
        for(int n=0;n<SyncState.MAX_UIDS;n++){first.add("a"+n);second.add("b"+n);}
        a.saved(first);a.start(groupA,groupA.guarded);b.saved(second);b.start(groupB,groupB.guarded);
        assertEquals(2*SyncState.MAX_UIDS,real.saved.size());assertTrue(real.blocks("a0"));assertTrue(real.blocks("b0"));
        Set<String> over=new HashSet<>(first);over.add("extra");
        assertThrows(IllegalArgumentException.class,()->a.saved(over));
        assertFalse(real.saved.contains("extra"));
    }

    @Test public void slotIndexMustBeInsideTheGroupLimit(){
        var hub=new CotHub(new Real());
        assertThrows(IllegalArgumentException.class,()->hub.port(-1));
        assertThrows(IllegalArgumentException.class,()->hub.port(GroupSlot.MAX_GROUPS));
    }

    @Test public void erasingOneControllerDropsOnlyItsReceivedUidsFromTheSharedFence()throws Exception {
        // 9 章の 36 を消去の道で確かめる。A を消去すると A だけが受けた uid は柵から外れ、B も受けた uid は残る。B は動き続ける。
        // Chapter 9 item 36 through the erase path. Erasing A drops uids only A received; uids B also received stay. B keeps running.
        var real=new Real();var hub=new CotHub(real);
        try(var nodeA=new LanControllerHarness(null,hub.port(0));var nodeB=new LanControllerHarness(null,hub.port(1))){
            nodeA.create();nodeB.create();
            var syncA=(CotSync)LanControllerHarness.field(nodeA.controller,"sync");var syncB=(CotSync)LanControllerHarness.field(nodeB.controller,"sync");
            assertTrue(syncA.registerReceivedUid("only-a"));assertTrue(syncA.registerReceivedUid("shared"));syncA.flush();
            assertTrue(syncB.registerReceivedUid("shared"));assertTrue(syncB.registerReceivedUid("only-b"));syncB.flush();
            assertTrue(real.blocks("only-a"));assertTrue(real.blocks("shared"));assertTrue(real.blocks("only-b"));
            nodeA.controller.erase();nodeA.drain();
            assertFalse(nodeA.ui.last.member);
            assertTrue(real.active);assertFalse(real.blocks("only-a"));assertTrue(real.blocks("shared"));assertTrue(real.blocks("only-b"));
            assertTrue(nodeB.ui.last.running);
        }
    }

    @Test public void twoControllersOverOneHubSaveOnlyTheirOwnPositionAndNotTheOtherGroupsObjects()throws Exception {
        // AC#1 と AC#7 を 2 つの LanController で確かめる。A に登録した受けた uid は、A の記録にだけ残り、B の記録（B へ送る物）には入らない。
        // AC#1 and AC#7 checked with two LanControllers. A received uid registered in A stays only in A's records, not in B's (what B sends).
        var real=new Real();var hub=new CotHub(real);
        try(var nodeA=new LanControllerHarness(null,hub.port(0));var nodeB=new LanControllerHarness(null,hub.port(1))){
            nodeA.create();nodeB.create();assertEquals(1,real.starts);
            var syncA=(CotSync)LanControllerHarness.field(nodeA.controller,"sync");
            assertTrue(syncA.registerReceivedUid("peer-a"));syncA.flush();
            assertTrue(real.blocks("peer-a"));
            String stale=LanControllerHarness.CLOCK.instant().plusSeconds(60).toString();
            real.listener.position("self",("<event uid=\"self\" stale=\""+stale+"\"/>").getBytes(StandardCharsets.UTF_8));
            real.listener.position("peer-a",("<event uid=\"peer-a\" stale=\""+stale+"\"><detail><__share scope=\"group\"/></detail></event>").getBytes(StandardCharsets.UTF_8));
            nodeA.work.syncRepeated.run();nodeB.work.syncRepeated.run();nodeA.drain();nodeB.drain();
            try(var group=nodeA.disk.load(LanControllerHarness.CLOCK)){
                var state=nodeA.disk.loadSync(group);assertNotNull(state.get("self"));assertTrue(state.receivedUids().contains("peer-a"));
            }
            try(var group=nodeB.disk.load(LanControllerHarness.CLOCK)){
                var state=nodeB.disk.loadSync(group);assertNotNull(state.get("self"));assertNull(state.get("peer-a"));assertFalse(state.receivedUids().contains("peer-a"));
            }
            // A を止めると、A の分は柵から外れ、B は動き続ける。
            // Stopping A drops A's share from the fence while B keeps running.
            nodeA.controller.disconnect();nodeA.drain();
            assertTrue(real.active);assertFalse(real.blocks("peer-a"));assertTrue(nodeB.ui.last.running);
        }
        assertFalse(real.active);
    }

    @Test public void ownUidReceivedFromAnyGroupIsPassedToNoGroup(){
        // AC#1: 自分の uid でも、どれかのグループから受けた物なら、どのグループへも位置として渡さない（受けた物を自分の位置として送り直さない）。
        // AC#1: even the own uid is passed to no group as a position if some group received it (a received object is never resent as the own position).
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of("self"));a.start(groupA,groupA.guarded);b.saved(Set.of());b.start(groupB,groupB.guarded);
        real.listener.position("self",xml("self",false));
        assertTrue(groupA.positions.isEmpty());assertTrue(groupB.positions.isEmpty());
        // A が止まって柵から外れたら、また B へ渡す。
        // Once A stops and leaves the fence, it is passed to B again.
        a.stop();real.listener.position("self",xml("self",false));
        assertTrue(groupA.positions.isEmpty());assertEquals(List.of("self"),groupB.positions);
    }

    @Test public void failedFirstStartStopsTheRealPortSoTheOtherGroupCanStart(){
        // 本物の口が使用中にしたあとで投げても、巻き戻しで止める。失敗したグループの stop が main に届く前に、もう片方が始められる。
        // Even if the real port throws after becoming active, the rollback stops it. The other group can start before the failed group's stop reaches main.
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of("x"));real.failStartAfterActive=true;
        assertThrows(IllegalStateException.class,()->a.start(groupA,groupA.guarded));
        assertFalse(real.active);assertEquals(1,real.stops);assertFalse(a.ready());
        real.failStartAfterActive=false;
        b.saved(Set.of("y"));b.start(groupB,groupB.guarded);
        assertTrue(real.active);assertEquals(2,real.starts);assertEquals(Set.of("y"),real.saved);assertEquals(1,groupB.captureStarts);
        // 遅れて届いた失敗したグループの stop は、動いている本物の口を止めない。
        // The failed group's late stop does not stop the running real port.
        a.stop();assertTrue(real.active);assertEquals(1,real.stops);assertEquals(Set.of("y"),real.saved);assertTrue(b.ready());
    }

    @Test public void stoppingAPortThatNeverStartedLeavesTheOtherGroupRunning(){
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupB=new Group();
        b.saved(Set.of("y"));b.start(groupB,groupB.guarded);
        a.saved(Set.of("x"));a.stop();
        assertTrue(real.active);assertEquals(0,real.stops);assertEquals(Set.of("y"),real.saved);assertTrue(b.ready());
        real.listener.position("self",xml("self",false));assertEquals(List.of("self"),groupB.positions);
    }

    @Test public void twoPortsForTheSameSlotCannotRunAtTheSameTime(){
        var real=new Real();var hub=new CotHub(real);var first=hub.port(0);var second=hub.port(0);var group1=new Group();var group2=new Group();
        first.saved(Set.of("x"));first.start(group1,group1.guarded);
        second.saved(Set.of("y"));
        assertThrows(IllegalStateException.class,()->second.start(group2,group2.guarded));
        assertEquals(Set.of("x"),real.saved);assertTrue(real.active);assertFalse(second.ready());
        real.listener.position("self",xml("self",false));assertEquals(List.of("self"),group1.positions);assertTrue(group2.positions.isEmpty());
        // 古い口を止めたら、同じ枠の新しい口を始められる。
        // After the old port stops, a new port for the same slot can start.
        first.stop();second.start(group2,group2.guarded);assertEquals(Set.of("y"),real.saved);
    }

    @Test public void failedFenceSaveLeavesTheHubAndTheFenceUnchanged(){
        // 本物の口の保存が投げたら、ハブの和もそのグループの受けた集合も変えない（ハブと柵が食い違わない）。
        // If the real port's save throws, neither the hub's union nor the group's received set changes (the hub and the fence never disagree).
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var groupA=new Group();
        a.saved(Set.of("x"));a.start(groupA,groupA.guarded);
        real.failSaved=true;
        assertThrows(IllegalArgumentException.class,()->a.saved(Set.of("x","z")));
        assertEquals(Set.of("x"),real.saved);
        real.listener.external("z");assertEquals(List.of("z"),groupA.externals);
        a.accept(record("z",false));assertTrue(real.accepted.isEmpty());
        a.accept(record("x",false));assertEquals(1,real.accepted.size());
    }

    @Test public void failureWhileAskingOneGroupForItsExternalMarkStopsOnlyThatGroup(){
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.saved(Set.of());a.start(groupA,groupA.guarded);b.saved(Set.of());b.start(groupB,groupB.guarded);
        groupA.throwOnMarked=new IllegalStateException("a");groupB.marked.add("m");
        assertTrue(real.listener.externalMarked("m"));
        assertEquals(List.of("a"),groupA.failures);assertTrue(groupB.failures.isEmpty());
    }

    @Test public void positionCanBeTurnedOffPerGroup(){
        // AC#5: グループごとに「位置を送る／送らない」を選べる（今は位置だけ）。送らないグループにだけ渡さない。
        // AC#5: each group can choose whether to send the position (only the position for now). Only the group that opted out gets nothing.
        var real=new Real();var hub=new CotHub(real);var a=hub.port(0);var b=hub.port(1);var groupA=new Group();var groupB=new Group();
        a.start(groupA,groupA.guarded);b.start(groupB,groupB.guarded);
        assertTrue(hub.sendsPosition(1));
        hub.sendPosition(1,false);assertFalse(hub.sendsPosition(1));assertTrue(hub.sendsPosition(0));
        real.listener.position("self",xml("self",false));
        assertEquals(List.of("self"),groupA.positions);assertTrue(groupB.positions.isEmpty());
        // 選んだ値は枠ごとで、口を作り直しても（止めて始め直す・足し直す）残る。
        // The choice is per slot and stays when the port is rebuilt (stopped and restarted, or re-added).
        b.stop();var again=hub.port(1);again.start(groupB,groupB.guarded);
        real.listener.position("self",xml("self",false));assertTrue(groupB.positions.isEmpty());
        hub.sendPosition(1,true);real.listener.position("self",xml("self",false));
        assertEquals(List.of("self"),groupB.positions);assertEquals(List.of("self","self","self"),groupA.positions);
        assertThrows(IllegalArgumentException.class,()->hub.sendPosition(GroupSlot.MAX_GROUPS,false));
    }
}
