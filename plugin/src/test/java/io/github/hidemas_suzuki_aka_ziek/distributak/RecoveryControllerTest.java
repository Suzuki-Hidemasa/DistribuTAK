// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class RecoveryControllerTest {
    @Test public void loneClearLegacySlotRetainsDecisionBAndCanOpenTransport()throws Exception {
        for(int offset:new int[]{0,StopMarker.SLOT_BYTES}){
            var disk=new LanControllerHarness.Disk(LanControllerHarness.freePort());
            try(var g=LanGroup.create(disk.port(),LanControllerHarness.CLOCK,new java.security.SecureRandom())){
                disk.save(g);disk.enableSix();disk.prepareNetwork(g);
            }
            disk.stopMarker.bytes[offset]^=1;
            assertEquals(StopMarker.Status.INVALID,disk.stopMarker.marker().inspect().status());
            try(var h=new LanControllerHarness(disk)){
                assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
                assertNotNull(h.endpoint());assertEquals(1,h.link.opens);assertTrue(h.ui.last.operationsReady);
            }
        }
    }
    @Test public void corruptedLegacyMigrationMarkerStaysInvalidAndNeverOpensTransport()throws Exception {
        var disk=new LanControllerHarness.Disk(LanControllerHarness.freePort());
        try(var g=LanGroup.create(disk.port(),LanControllerHarness.CLOCK,new java.security.SecureRandom())){
            disk.save(g);
            assertEquals(5,java.nio.ByteBuffer.wrap(disk.envelope.open(disk.state.value)).getInt());
            disk.enableSix();disk.prepareNetwork(g);
            assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
        }
        byte[] state=disk.state.value.clone(),settings=disk.settings.value.clone();
        disk.stopMarker.bytes[0]^=1;
        disk.stopMarker.bytes[StopMarker.SLOT_BYTES]^=1;
        byte[] invalid=disk.stopMarker.bytes.clone();int writes=disk.stopMarker.writes;
        assertEquals(StopMarker.Status.INVALID,disk.stopMarker.marker().inspect().status());
        try(var h=new LanControllerHarness(disk)){
            assertEquals(StopMarker.Status.INVALID,disk.stopMarker.marker().inspect().status());
            assertNull(h.endpoint());assertEquals(0,h.link.opens);
            assertNull(LanControllerHarness.field(h.controller,"sync"));
            assertNull(LanControllerHarness.field(h.controller,"dht"));
            assertNull(LanControllerHarness.field(h.controller,"recovery"));
            assertTrue(h.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertFalse(h.ui.last.operationsReady);
            h.offset.addAndGet(300_000_000_000L);h.tick();h.tick();
            assertNull(h.endpoint());assertEquals(0,h.link.opens);assertEquals(writes,disk.stopMarker.writes);
            assertArrayEquals(invalid,disk.stopMarker.bytes);assertArrayEquals(state,disk.state.value);
            assertArrayEquals(settings,disk.settings.value);assertFalse(disk.erased);
        }
    }
    /**
     * 版 5 で口を開いたあとに印が壊れたら、次の保存で INVALID の固定文を出し、開いている口を閉じる（DTAK-20。04 §4.5）。
     * <p>
     * When the marker breaks after a version 5 endpoint opened, the next save shows the INVALID fixed text and closes the open endpoint (DTAK-20, 04 §4.5).
     */
    @Test public void legacyMarkerCorruptedWhileRunningShowsInvalidTextAndClosesEndpoint()throws Exception {
        var wall=new LanAutomaticRenewalTest.Wall();
        var disk=new LanControllerHarness.Disk(LanControllerHarness.freePort());
        try(var g=LanGroup.create(disk.port(),LanControllerHarness.CLOCK,new java.security.SecureRandom())){
            // 版 5 のうちに同期の記録も初期化しておく。初期化がまだだと起動の loadSync が群を保存し、版 6 に移ってしまう。
            // Initialize the sync record while still at version 5; otherwise the startup loadSync saves the group and moves it to version 6.
            disk.save(g);disk.loadSync(g);disk.enableSix();
        }
        assertEquals(5,java.nio.ByteBuffer.wrap(disk.envelope.open(disk.state.value)).getInt());
        try(var h=new LanControllerHarness(disk,CotPort.NONE,wall)){
            var endpoint=h.endpoint();
            assertNotNull(endpoint);assertEquals(1,h.link.opens);assertTrue(h.ui.last.operationsReady);
            assertNull(LanBehaviourWiringTest.group(h).management);
            assertEquals(StopMarker.Status.CLEAR,disk.stopMarker.marker().inspect().status());
            disk.stopMarker.bytes[0]^=1;
            disk.stopMarker.bytes[StopMarker.SLOT_BYTES]^=1;
            assertEquals(StopMarker.Status.INVALID,disk.stopMarker.marker().inspect().status());
            byte[] invalid=disk.stopMarker.bytes.clone(),state=disk.state.value.clone(),settings=disk.settings.value.clone();
            int writes=disk.stopMarker.writes;
            // 管理者の自己更新の保存を起こす。印が壊れているので保存は拒否される。
            // Trigger the administrator's own renewal save, which the broken marker refuses.
            wall.now.addAndGet(20L*86_400_000);LanAutomaticRenewalTest.allowReview(h);h.tick();
            assertNull(h.endpoint());assertNotEquals(UdpEndpoint.CloseReason.RUNNING,endpoint.closeReason());
            assertNull(LanControllerHarness.field(h.controller,"sync"));
            assertNull(LanControllerHarness.field(h.controller,"dht"));
            assertNull(LanControllerHarness.field(h.controller,"recovery"));
            assertTrue(h.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertFalse(h.ui.last.operationsReady);
            h.offset.addAndGet(300_000_000_000L);h.tick();h.tick();
            assertNull(h.endpoint());assertEquals(1,h.link.opens);
            assertTrue(h.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertEquals(writes,disk.stopMarker.writes);assertArrayEquals(invalid,disk.stopMarker.bytes);
            assertArrayEquals(state,disk.state.value);assertArrayEquals(settings,disk.settings.value);assertFalse(disk.erased);
        }
    }
    /**
     * 版 5 の復旧中（限定の口）に印が壊れたら、復旧の保存で INVALID の固定文を出し、限定の口を閉じる（DTAK-29。04 §4.5）。
     * <p>
     * When the marker breaks during version 5 recovery (limited endpoint), the recovery save shows the INVALID fixed text and closes the limited endpoint (DTAK-29, 04 §4.5).
     */
    @Test public void legacyMarkerCorruptedDuringRecoveryShowsInvalidTextAndClosesEndpoint()throws Exception{
        var disks=LanProofRenewalTest.legacyPair();
        try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
            var body=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,a.groupId,1,LanControllerHarness.CLOCK.millis(),List.of(StoredUpdatesTest.key(81)),a.administratorSecret);
            a.state.acceptRevocations(body);disks[0].save(a);
            // 加入者は版 5 のまま印だけを確保し、止める印を書く。
            // The member stays at version 5, allocates only the marker, and writes a stop marker.
            disks[1].loadSync(m);disks[1].enableSix();disks[1].prepareNetwork(m);
            disks[1].stopMarker.marker().active(new StopMarker.Target(m.saveSeq,1,new byte[32],new byte[32],StopMarker.RECEIVED));
        }
        assertEquals(5,java.nio.ByteBuffer.wrap(disks[1].envelope.open(disks[1].state.value)).getInt());
        try(var m=new LanControllerHarness(disks[1])){
            var endpoint=m.endpoint();assertNotNull(endpoint);
            assertNull(LanBehaviourWiringTest.group(m).management);assertNotNull(LanBehaviourWiringTest.group(m).recoveryRequirement);
            assertNull(LanControllerHarness.field(m.controller,"sync"));
            // 限定の口を開いたあと、復旧の保存の前に印を壊す。
            // Break the marker after the limited endpoint opened and before the recovery save.
            disks[1].stopMarker.bytes[0]^=1;disks[1].stopMarker.bytes[StopMarker.SLOT_BYTES]^=1;
            assertEquals(StopMarker.Status.INVALID,disks[1].stopMarker.marker().inspect().status());
            byte[] invalid=disks[1].stopMarker.bytes.clone(),state=disks[1].state.value.clone(),settings=disks[1].settings.value.clone();
            int writes=disks[1].stopMarker.writes;
            try(var a=new LanControllerHarness(disks[0])){
                long deadline=System.nanoTime()+5_000_000_000L;
                while(true){
                    var c=(CorePersistenceCoordinator)LanControllerHarness.field(m.controller,"persistence");
                    if(m.endpoint()==null&&(c==null||c.state()!=CorePersistenceCoordinator.State.RECOVERING_REVOCATIONS))break;
                    if(System.nanoTime()>deadline)fail("recovery did not stop; state="+(c==null?"none":c.state()));
                    // 握手の再送も注入した時計で進める。
                    // Advance handshake retries with the injected clock.
                    a.offset.addAndGet(100_000_000L);m.offset.addAndGet(100_000_000L);
                    a.tick();m.tick();Thread.sleep(5);
                }
            }
            m.tick();
            assertNull(m.endpoint());assertNotEquals(UdpEndpoint.CloseReason.RUNNING,endpoint.closeReason());
            assertNull(LanControllerHarness.field(m.controller,"sync"));
            assertNull(LanControllerHarness.field(m.controller,"dht"));
            assertTrue(m.ui.last.text,m.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertFalse(m.ui.last.operationsReady);
            int opens=m.link.opens;
            m.offset.addAndGet(300_000_000_000L);m.tick();m.tick();
            assertNull(m.endpoint());assertEquals(opens,m.link.opens);
            assertTrue(m.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertEquals(writes,disks[1].stopMarker.writes);assertArrayEquals(invalid,disks[1].stopMarker.bytes);
            assertArrayEquals(state,disks[1].state.value);assertArrayEquals(settings,disks[1].settings.value);assertFalse(disks[1].erased);
        }
    }
    /**
     * 版 6 の復旧中（限定の口）に印が壊れたら、復旧の保存で INVALID の固定文を出し、限定の口を閉じる（DTAK-37。04 §4.5）。
     * <p>
     * When the marker breaks during version 6 recovery (limited endpoint), the recovery save shows the INVALID fixed text and closes the limited endpoint (DTAK-37, 04 §4.5).
     */
    @Test public void markerCorruptedDuringVersionSixRecoveryShowsInvalidTextAndClosesEndpoint()throws Exception{
        var disks=LanProofRenewalTest.legacyPair();
        try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
            var body=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,a.groupId,1,LanControllerHarness.CLOCK.millis(),List.of(StoredUpdatesTest.key(81)),a.administratorSecret);
            a.state.acceptRevocations(body);disks[0].save(a);
            // 加入者を版 6 で保存し、止める印を書く。
            // Save the member at version 6 and write a stop marker.
            disks[1].enableSix();disks[1].save(m);
            disks[1].stopMarker.marker().active(new StopMarker.Target(m.saveSeq,1,new byte[32],new byte[32],StopMarker.RECEIVED));
        }
        assertEquals(6,java.nio.ByteBuffer.wrap(disks[1].envelope.open(disks[1].state.value)).getInt());
        try(var m=new LanControllerHarness(disks[1])){
            var endpoint=m.endpoint();assertNotNull(endpoint);
            assertNotNull(LanBehaviourWiringTest.group(m).management);assertNotNull(LanBehaviourWiringTest.group(m).recoveryRequirement);
            assertNull(LanControllerHarness.field(m.controller,"sync"));
            // 限定の口を開いたあと、復旧の保存の前に印を壊す。
            // Break the marker after the limited endpoint opened and before the recovery save.
            disks[1].stopMarker.bytes[0]^=1;disks[1].stopMarker.bytes[StopMarker.SLOT_BYTES]^=1;
            assertEquals(StopMarker.Status.INVALID,disks[1].stopMarker.marker().inspect().status());
            byte[] invalid=disks[1].stopMarker.bytes.clone(),state=disks[1].state.value.clone(),settings=disks[1].settings.value.clone();
            int writes=disks[1].stopMarker.writes;
            try(var a=new LanControllerHarness(disks[0])){
                long deadline=System.nanoTime()+5_000_000_000L;
                while(true){
                    var c=(CorePersistenceCoordinator)LanControllerHarness.field(m.controller,"persistence");
                    if(m.endpoint()==null&&(c==null||c.state()!=CorePersistenceCoordinator.State.RECOVERING_REVOCATIONS))break;
                    if(System.nanoTime()>deadline)fail("recovery did not stop; state="+(c==null?"none":c.state()));
                    // 握手の再送も注入した時計で進める。
                    // Advance handshake retries with the injected clock.
                    a.offset.addAndGet(100_000_000L);m.offset.addAndGet(100_000_000L);
                    a.tick();m.tick();Thread.sleep(5);
                }
            }
            m.tick();
            assertNull(m.endpoint());assertNotEquals(UdpEndpoint.CloseReason.RUNNING,endpoint.closeReason());
            assertNull(LanControllerHarness.field(m.controller,"sync"));
            assertNull(LanControllerHarness.field(m.controller,"dht"));
            assertTrue(m.ui.last.text,m.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertFalse(m.ui.last.operationsReady);
            int opens=m.link.opens;
            m.offset.addAndGet(300_000_000_000L);m.tick();m.tick();
            assertNull(m.endpoint());assertEquals(opens,m.link.opens);
            assertTrue(m.ui.last.text.contains("保存した停止の記録を確かめられません。通信を止めています"));
            assertEquals(writes,disks[1].stopMarker.writes);assertArrayEquals(invalid,disks[1].stopMarker.bytes);
            assertArrayEquals(state,disks[1].state.value);assertArrayEquals(settings,disks[1].settings.value);assertFalse(disks[1].erased);
        }
    }
    @Test public void recoveryCompletionDiscardsQueuedInputBeforeStartingNormalSynchronization()throws Exception {
        try(var h=new LanControllerHarness()){
            h.create();
            ((CotSync)LanControllerHarness.field(h.controller,"sync")).close();
            var sync=LanController.class.getDeclaredField("sync");sync.setAccessible(true);sync.set(h.controller,null);
            var stop=LanController.class.getDeclaredMethod("stopDht");stop.setAccessible(true);stop.invoke(h.controller);
            var limited=LanController.class.getDeclaredField("recoveringNetwork");limited.setAccessible(true);limited.setBoolean(h.controller,true);
            var inbox=(SyncInbox)LanControllerHarness.field(h.controller,"inbox");
            assertTrue(inbox.offer(0,new byte[32],new byte[16],new byte[]{1},0));assertEquals(1,inbox.size());
            var finish=LanController.class.getDeclaredMethod("finishRecovery");finish.setAccessible(true);finish.invoke(h.controller);
            assertEquals(0,inbox.size());assertNotNull(LanControllerHarness.field(h.controller,"sync"));
        }
    }
    @Test public void candidateLessStartupOpensOnlyLimitedTransportBeforeFirst()throws Exception{
        var disk=new LanControllerHarness.Disk(LanControllerHarness.freePort());disk.enableSix();
        try(var g=LanGroup.create(disk.port(),LanControllerHarness.CLOCK,new java.security.SecureRandom())){
            disk.save(g);disk.stopMarker.marker().active(new StopMarker.Target(g.saveSeq,1,new byte[32],new byte[32],StopMarker.RECEIVED));
        }
        try(var h=new LanControllerHarness(disk)){
            assertNotNull(h.endpoint());assertNull(LanControllerHarness.field(h.controller,"sync"));assertNull(LanControllerHarness.field(h.controller,"dht"));
            var c=(CorePersistenceCoordinator)LanControllerHarness.field(h.controller,"persistence");
            assertEquals(CorePersistenceCoordinator.State.RECOVERING_REVOCATIONS,c.state());
            assertTrue(h.ui.last.text.contains("保存がいっぱい"));assertEquals(0,disk.reserves);
            h.controller.sendTest();h.drain();assertTrue(h.ui.last.text.contains("保存がいっぱい"));assertEquals(0,disk.spillOpens);
        }
    }
    @Test public void memberRetrievesOriginalSignedListAndStartsNormalTrafficAfterClear()throws Exception{
        var disks=LanProofRenewalTest.legacyPair();byte[] expected;
        try(var a=disks[0].load(LanControllerHarness.CLOCK);var m=disks[1].load(LanControllerHarness.CLOCK)){
            var body=AdminRecords.list(AdminRecords.Kind.REVOCATIONS,a.groupId,1,LanControllerHarness.CLOCK.millis(),List.of(StoredUpdatesTest.key(81)),a.administratorSecret);
            expected=body.encode();a.state.acceptRevocations(body);disks[0].save(a);
            disks[1].enableSix();disks[1].save(m);
            disks[1].stopMarker.marker().active(new StopMarker.Target(m.saveSeq,1,new byte[32],new byte[32],StopMarker.RECEIVED));
        }
        try(var a=new LanControllerHarness(disks[0]);var m=new LanControllerHarness(disks[1])){
            long deadline=System.nanoTime()+5_000_000_000L;
            while(true){
                var c=(CorePersistenceCoordinator)LanControllerHarness.field(m.controller,"persistence");
                if(c!=null&&c.state()==CorePersistenceCoordinator.State.RUNNING)break;
                if(System.nanoTime()>deadline){
                    var recovery=LanControllerHarness.field(m.controller,"recovery");
                    var sender=(ManagementPageSender)LanControllerHarness.field(LanControllerHarness.field(a.controller,"recovery"),"sender");
                    fail("recovery timeout; state="+(c==null?"none":c.state())+" requests="+(recovery==null?0:LanControllerHarness.field(recovery,"requests"))
                            +" sender-active="+sender.active()+" sender-failed="+sender.failed()+" held="+sender.heldBytes());
                }
                // 握手の再送も注入した時計で進め、実時間の再送待ちに試験を依存させない。
                // Advance handshake retries with the injected clock so the test does not depend on real-time retry waits.
                a.offset.addAndGet(100_000_000L);m.offset.addAndGet(100_000_000L);
                a.tick();m.tick();Thread.sleep(5);
            }
            assertEquals(StopMarker.Status.CLEAR,disks[1].stopMarker.marker().inspect().status());
            assertArrayEquals(expected,LanBehaviourWiringTest.group(m).state.revocations().encode());
            assertNotNull(LanControllerHarness.field(m.controller,"sync"));assertNotNull(LanControllerHarness.field(m.controller,"dht"));
        }
    }
}
