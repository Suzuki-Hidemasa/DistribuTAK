// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import java.nio.file.*;
import java.util.*;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 端末で 1 つの LanGroups が、起動・立ち直り・グループを足す・2 つ目を消すを受け持つことを、
 * 実物の一時ディレクトリの目録と偽の Keystore、試験用の制御で確かめる（04 §8.4）。
 * <p>
 * Checks that the single per-device LanGroups handles start, recovery, adding a group and erasing the second one,
 * with an inventory in a real temporary directory, a fake Keystore and test controllers (04 §8.4).
 */
public class LanGroupsTest {
    private Path root;
    private GroupInventoryTest.Disk keys;
    private GroupInventory inventory;
    private final List<String> calls=new ArrayList<>();
    private final LanControllerHarness.Queue work=new LanControllerHarness.Queue();
    private final List<LanControllerHarness> harnesses=new ArrayList<>();
    private Runnable beforeRemove=()->{};

    @Before public void setUp()throws Exception {
        root=Files.createTempDirectory("distributak-lan-groups-");
        keys=new GroupInventoryTest.Disk(root.toFile());
        inventory=new GroupInventory(root.toFile(),keys);
    }
    @After public void tearDown()throws Exception {
        for(var harness:harnesses)harness.close();
        try(var walk=Files.walk(root)){for(Path path:walk.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(path);}
    }

    /**
     * 目録の口を、呼ばれた順を覚えながら実物の目録へ渡す。
     * <p>
     * Passes the inventory operations to the real inventory while recording the call order.
     */
    private final LanGroups.Slots slots=new LanGroups.Slots(){
        public void recover()throws Exception{calls.add("recover");inventory.recover(keys,keys,file->{});}
        public Set<Integer> listed()throws Exception{calls.add("listed");return inventory.slots();}
        public GroupSlot slot(int index){return GroupSlot.of(root.toFile(),index);}
        public GroupSlot add()throws Exception{
            calls.add("add");
            return inventory.add(slot->{Files.createDirectories(slot.directory.toPath());Files.write(new File(slot.directory,"settings.bin").toPath(),new byte[]{1});keys.aliases.add(slot.alias);return slot;},keys,keys,file->{});
        }
        public void remove(int index)throws Exception{calls.add("remove:"+index);beforeRemove.run();inventory.remove(index,keys,keys,file->{},()->{},()->{});}
        public void reset()throws Exception{calls.add("reset");inventory.reset(keys,keys,file->{});}
    };

    private LanControllerHarness harness()throws Exception {
        var harness=new LanControllerHarness();harnesses.add(harness);return harness;
    }
    /**
     * 枠を開くたびに試験用の制御を 1 つ作る工場。
     * <p>
     * A factory that builds one test controller each time a slot is opened.
     */
    private final Map<Integer,LanControllerHarness> opened=new HashMap<>();
    private final LanGroups.Controllers controllers=slot->{
        calls.add("open:"+slot.index);
        var harness=harness();opened.put(slot.index,harness);return harness.controller;
    };

    private GroupSlot populate(int index)throws Exception {
        GroupSlot slot=GroupSlot.of(root.toFile(),index);
        Files.createDirectories(slot.directory.toPath());
        for(String name:new String[]{"state.bin","settings.bin","sync.bin","external.bin"})
            Files.write(slot.directory.toPath().resolve(name),new byte[]{(byte)(index+1),2,3});
        keys.aliases.add(slot.alias);
        return slot;
    }
    private Map<String,byte[]> snapshot(GroupSlot slot)throws Exception {
        Map<String,byte[]> result=new TreeMap<>();
        try(var walk=Files.walk(slot.directory.toPath())){
            for(Path path:walk.filter(Files::isRegularFile).toList())result.put(slot.directory.toPath().relativize(path).toString(),Files.readAllBytes(path));
        }
        return result;
    }
    private static void assertSameFiles(Map<String,byte[]> expected,Map<String,byte[]> actual) {
        assertEquals(expected.keySet(),actual.keySet());
        for(String name:expected.keySet())assertArrayEquals(name,expected.get(name),actual.get(name));
    }
    private LanGroups groups(LanControllerHarness first) {
        return new LanGroups(first.controller,slots,controllers,work,Runnable::run);
    }
    private void drainAll() {
        for(int i=0;i<8;i++){work.drain();for(var harness:new ArrayList<>(harnesses))harness.drain();}
    }

    @Test public void recoveryRunsOnceOnTheWorkerBeforeTheSecondGroupOpens()throws Exception {
        populate(0);
        inventory.reserve();populate(1);
        var first=harness();
        var groups=groups(first);
        groups.start();
        // 立ち直りは呼んだスレッドでは走らず、作業スレッドで走る。
        // Recovery does not run on the calling thread; it runs on the worker.
        assertTrue(calls.isEmpty());
        drainAll();
        assertEquals(List.of("recover","listed","open:1"),calls);
        assertSame(opened.get(1).controller,groups.controller(1));
        assertSame(first.controller,groups.controller(0));
        assertNull(groups.notice());
        // 2 回目の start は何もしない（開いている枠で立ち直りを呼ばない）。
        // A second start does nothing (recovery is never called while a slot is open).
        groups.start();drainAll();
        assertEquals(List.of("recover","listed","open:1"),calls);
    }

    @Test public void erasingTheSecondGroupKeepsTheFirstGroupsStoreKeyAndSession()throws Exception {
        // AC#2: B を消しても、A の保存・鍵・セッションは残る。
        // AC#2: erasing B keeps A's store, key and session.
        GroupSlot firstSlot=populate(0);
        inventory.reserve();GroupSlot secondSlot=populate(1);
        var a=harness();var peer=harness();
        a.create();peer.beginJoin(a);
        LanControllerHarness.until(()->peer.ui.last.member&&a.logs.contains("LAN_MEMBER_ISSUED"),a,peer);
        a.controller.connect();a.drain();
        byte[] id;try(var saved=peer.disk.load(LanControllerHarness.CLOCK)){id=saved.id();}
        LanControllerHarness.until(()->a.endpoint().isEstablished(id),a,peer);
        var endpoint=a.endpoint();
        var groups=groups(a);
        groups.start();drainAll();
        var b=opened.get(1);
        b.create();
        assertNotNull(b.endpoint());
        var firstBefore=snapshot(firstSlot);
        byte[] firstState=a.disk.state.value.clone();
        // B の消去は、B の通信を止めて手放したあとでだけ枠を消す。
        // Erasing B deletes the slot only after B's network is stopped and released.
        beforeRemove=()->{
            try{assertNull(b.endpoint());assertTrue(b.work.closed);}catch(Exception e){throw new AssertionError(e);}
            calls.add("checked-stopped");
        };
        groups.remove(1);
        drainAll();
        assertTrue(calls.containsAll(List.of("remove:1","checked-stopped")));
        assertNull(groups.controller(1));
        assertEquals(LanGroups.REMOVED,groups.notice());
        // B の枠は、ディレクトリ・鍵・目録から消えている。
        // B's slot is gone from the directory, key, and inventory.
        assertFalse(secondSlot.directory.exists());
        assertFalse(keys.aliases.contains(secondSlot.alias));
        assertEquals(Set.of(0),inventory.slots());
        // A の保存・鍵・セッションは同じまま。
        // A's store, key and session are unchanged.
        assertSameFiles(firstBefore,snapshot(firstSlot));
        assertTrue(keys.aliases.contains(firstSlot.alias));
        assertFalse(a.disk.erased);
        assertArrayEquals(firstState,a.disk.state.value);
        assertSame(groups.controller(0),a.controller);
        assertSame(endpoint,a.endpoint());
        assertTrue(endpoint.isEstablished(id));
        assertTrue(a.ui.last.member);
        // 止めた B は、時間が進んでも動かない。
        // The stopped B does not run even when time passes.
        byte[] bState=b.disk.state.value==null?null:b.disk.state.value.clone();
        b.tick();
        assertArrayEquals(bState,b.disk.state.value);
        assertNull(b.endpoint());
        // A はそのまま通信を続けられる。
        // A can keep communicating.
        a.offset.addAndGet(5_000_000_000L);peer.offset.addAndGet(5_000_000_000L);
        LanControllerHarness.until(()->endpoint.isEstablished(id),a,peer);
    }

    @Test public void failedRemovalCanBeRetriedWithoutTouchingTheFirst()throws Exception {
        GroupSlot firstSlot=populate(0);
        inventory.reserve();GroupSlot secondSlot=populate(1);
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        var b=opened.get(1);
        var firstBefore=snapshot(firstSlot);
        // 1 回目の外しは失敗する。B は止まって捨てられ、枠は残る。
        // The first removal fails. B is stopped and dropped; the slot remains.
        int[] failures={1};
        beforeRemove=()->{if(failures[0]-->0)throw new IllegalStateException("private detail");};
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVE_FAILED,groups.notice());
        assertNull(groups.controller(1));
        assertTrue(b.work.closed);
        assertEquals(Set.of(0,1),inventory.slots());
        // もう一度押すと、制御の無い枠をそのまま外す。
        // Pressing again removes the slot that has no controller.
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVED,groups.notice());
        assertFalse(secondSlot.directory.exists());
        assertFalse(keys.aliases.contains(secondSlot.alias));
        assertEquals(Set.of(0),inventory.slots());
        assertSameFiles(firstBefore,snapshot(firstSlot));
        assertTrue(keys.aliases.contains(firstSlot.alias));
        assertSame(a.controller,groups.controller(0));
        assertTrue(a.ui.last.ready);
    }

    @Test public void brokenInventoryKeepsTheFirstGroupAndOffersOnlyTheSecondErase()throws Exception {
        // 9 章の 38: 目録が壊れていても 1 つ目は動き、2 つ目は開かずに固定文で知らせる。勝手には消さない。
        // Chapter 9 item 38: with a broken inventory the first runs, the second is not opened and a fixed text is shown. Nothing is deleted automatically.
        GroupSlot firstSlot=populate(0);GroupSlot secondSlot=populate(1);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        var firstBefore=snapshot(firstSlot);var secondBefore=snapshot(secondSlot);
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        assertEquals(List.of("recover"),calls);
        assertEquals(LanGroups.UNREADABLE,groups.notice());
        assertTrue(groups.broken());
        assertNull(groups.controller(1));
        assertTrue(a.ui.last.ready);
        assertSameFiles(firstBefore,snapshot(firstSlot));
        assertSameFiles(secondBefore,snapshot(secondSlot));
        assertTrue(keys.aliases.contains(secondSlot.alias));
        // 壊れているあいだは、グループを足さない。
        // While broken, no group is added.
        groups.add();drainAll();
        assertFalse(calls.contains("add"));
        // 利用者が 2 つ目の消去を押したときだけ消す。
        // Deletion happens only when the user presses erase for the second group.
        groups.remove(1);drainAll();
        assertTrue(calls.contains("reset"));
        assertFalse(secondSlot.directory.exists());
        assertFalse(keys.aliases.contains(secondSlot.alias));
        assertSameFiles(firstBefore,snapshot(firstSlot));
        assertTrue(keys.aliases.contains(firstSlot.alias));
        assertEquals(Set.of(0),inventory.slots());
        assertFalse(groups.broken());
        assertEquals(LanGroups.REMOVED,groups.notice());
        assertTrue(a.ui.last.ready);
    }

    @Test public void unknownSlotDirectoryIsAlsoReportedWithoutDeleting()throws Exception {
        populate(0);GroupSlot stray=populate(1);
        var before=snapshot(stray);
        var groups=groups(harness());
        groups.start();drainAll();
        assertEquals(LanGroups.UNREADABLE,groups.notice());
        assertNull(groups.controller(1));
        assertSameFiles(before,snapshot(stray));
        assertFalse(calls.contains("open:1"));
    }

    @Test public void addingWaitsForRecoveryAndStopsAtTheLimit()throws Exception {
        populate(0);
        var groups=groups(harness());
        // 立ち直りの前は足さない。
        // Nothing is added before recovery.
        groups.add();drainAll();
        assertFalse(calls.contains("add"));
        assertEquals(LanGroups.ADD_REFUSED,groups.notice());
        groups.start();drainAll();
        groups.add();drainAll();
        assertEquals(List.of("recover","listed","add","open:1"),calls);
        assertNotNull(groups.controller(1));
        assertEquals(Set.of(0,1),inventory.slots());
        // 上限は 2 つ。3 つ目は断り、1 つ目と 2 つ目は変わらない。
        // The limit is two. A third is refused; the first and second stay.
        var second=groups.controller(1);
        groups.add();drainAll();
        assertEquals(LanGroups.ADD_REFUSED,groups.notice());
        assertSame(second,groups.controller(1));
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void failedControllerAfterAddingRemovesTheNewSlot()throws Exception {
        populate(0);
        LanGroups.Controllers failing=slot->{calls.add("open:"+slot.index);throw new IllegalStateException("private detail");};
        var groups=new LanGroups(harness().controller,slots,failing,work,Runnable::run);
        groups.start();drainAll();
        groups.add();drainAll();
        assertEquals(List.of("recover","listed","add","open:1","remove:1"),calls);
        assertNull(groups.controller(1));
        assertEquals(Set.of(0),inventory.slots());
        assertFalse(GroupSlot.of(root.toFile(),1).directory.exists());
        assertEquals(LanGroups.ADD_REFUSED,groups.notice());
    }

    @Test public void firstGroupCannotBeRemovedHere()throws Exception {
        GroupSlot firstSlot=populate(0);
        var before=snapshot(firstSlot);
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        groups.remove(0);drainAll();
        assertFalse(calls.stream().anyMatch(call->call.startsWith("remove")||"reset".equals(call)));
        assertSameFiles(before,snapshot(firstSlot));
        assertSame(a.controller,groups.controller(0));
        assertTrue(a.ui.last.ready);
    }

    @Test public void closeStopsEveryGroup()throws Exception {
        populate(0);inventory.reserve();populate(1);
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        var b=opened.get(1);
        groups.close();drainAll();
        assertTrue(a.work.closed);
        assertTrue(b.work.closed);
        assertTrue(work.closed);
        // 閉じたあとの操作は何もしない。
        // Operations after close do nothing.
        groups.add();groups.remove(1);drainAll();
        assertFalse(calls.contains("add"));
        assertFalse(calls.contains("remove:1"));
    }
}
