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
    private Exception recoverFailure;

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
        public void recover()throws Exception{calls.add("recover");if(recoverFailure!=null)throw recoverFailure;inventory.recover(keys,keys,file->{});}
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
        for(String name:new String[]{"state.bin","settings.bin","sync.bin","external.bin",PositionChoice.FILE})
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
        // 壊れているあいだは、グループを足さない。固定文は上書きしない。
        // While broken, no group is added. The fixed text is not overwritten.
        groups.add();drainAll();
        assertFalse(calls.contains("add"));
        assertEquals(LanGroups.UNREADABLE,groups.notice());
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

    @Test public void addingWorksRightAfterTheBrokenInventoryIsReset()throws Exception {
        // 必修 1: reset が成功したら、次の起動を待たずに 2 つ目を足せる。
        // Required 1: once reset succeeds, a second group can be added without waiting for the next start.
        populate(0);populate(1);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        var groups=groups(harness());
        groups.start();drainAll();
        assertTrue(groups.broken());
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVED,groups.notice());
        groups.add();drainAll();
        assertTrue(calls.contains("add"));
        assertNotNull(groups.controller(1));
        assertNull(groups.notice());
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void temporaryRecoveryFailureAsksForRestartAndKeepsTheSecond()throws Exception {
        // 決定 A: 一時的な読み書きの失敗は「起動し直してください」。消去は勧めず、2 つ目は残す。
        // Decision A: a temporary read/write failure asks for a restart. Erasing is not offered and the second group stays.
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var before=snapshot(second);
        recoverFailure=new java.io.IOException("private detail");
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        assertEquals(LanGroups.UNOPENABLE,groups.notice());
        assertFalse(groups.broken());
        assertNull(groups.controller(1));
        assertTrue(a.ui.last.ready);
        // 足さない・消さない。固定文はそのまま。
        // Nothing is added or deleted. The fixed text stays.
        groups.add();groups.remove(1);drainAll();
        assertEquals(List.of("recover"),calls);
        assertEquals(LanGroups.UNOPENABLE,groups.notice());
        assertSameFiles(before,snapshot(second));
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void controllerFailureAtStartAsksForRestartEvenForSecurityExceptions()throws Exception {
        // 決定 A: 制御を作る失敗は、例外の型によらず「起動し直してください」（型で分けない）。
        // Decision A: a failure to build the controller asks for a restart whatever the exception type (not split by type).
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var before=snapshot(second);
        LanGroups.Controllers failing=slot->{calls.add("open:"+slot.index);throw new SecurityException("private detail");};
        var groups=new LanGroups(harness().controller,slots,failing,work,Runnable::run);
        groups.start();drainAll();
        assertEquals(List.of("recover","listed","open:1"),calls);
        assertEquals(LanGroups.UNOPENABLE,groups.notice());
        assertFalse(groups.broken());
        // 開けなかった枠は目録に残り、足すのも消すのも断る（固定文はそのまま）。
        // The unopened slot stays listed; adding and erasing are refused (the fixed text stays).
        groups.add();groups.remove(1);drainAll();
        assertFalse(calls.contains("add"));
        assertFalse(calls.contains("remove:1"));
        assertEquals(LanGroups.UNOPENABLE,groups.notice());
        assertSameFiles(before,snapshot(second));
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void linkedSecondSlotAtStartAsksForRestartNotErase()throws Exception {
        // リンクの枠は「目録が壊れている・目録に無い枠」に当たらないので、消去を勧めない。
        // A linked slot is neither a broken inventory nor a slot missing from it, so erasing is not offered.
        populate(0);inventory.reserve();
        Path elsewhere=Files.createDirectories(root.resolve("elsewhere"));
        Files.createSymbolicLink(GroupSlot.of(root.toFile(),1).directory.toPath(),elsewhere);
        var groups=groups(harness());
        groups.start();drainAll();
        assertEquals(LanGroups.UNOPENABLE,groups.notice());
        assertFalse(groups.broken());
        assertTrue(Files.isDirectory(elsewhere));
    }

    @Test public void slotBeyondTheLimitCannotBeErasedAndSaysSo()throws Exception {
        // 上限の外の枠は「目録に無い枠」として知らせるが、消去は何度押しても断るので、別の文にする。
        // A slot beyond the limit is reported as missing from the inventory, but erasing is always refused, so a different text is shown.
        populate(0);
        Path beyond=Files.createDirectories(root.resolve("distributak-slot2"));
        Files.write(beyond.resolve("state.bin"),new byte[]{9});
        var groups=groups(harness());
        groups.start();drainAll();
        assertEquals(LanGroups.UNREADABLE,groups.notice());
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVE_REFUSED,groups.notice());
        assertTrue(groups.broken());
        assertTrue(Files.exists(beyond.resolve("state.bin")));
    }

    @Test public void closeThenReportsWhetherTheNetworkStoppedCleanly()throws Exception {
        var clean=harness();clean.create();
        Boolean[] cleanResult={null};
        assertTrue(clean.controller.closeThen(stopped->cleanResult[0]=stopped));
        clean.drain();
        assertEquals(Boolean.TRUE,cleanResult[0]);
        // 止めたあとの closeThen は false を返し、after を走らせない。
        // closeThen after stopping returns false and does not run after.
        assertFalse(clean.controller.closeThen(stopped->{throw new AssertionError("must not run");}));
        // stopNetwork が投げても、手放してから after に false を渡す。
        // Even when stopNetwork throws, after receives false once the group is released.
        var failing=harness();failing.create();
        failing.main.close();
        Boolean[] failingResult={null};
        assertTrue(failing.controller.closeThen(stopped->failingResult[0]=stopped));
        failing.work.drain();
        assertEquals(Boolean.FALSE,failingResult[0]);
        assertEquals(1,Collections.frequency(failing.logs,"LAN_STOPPED"));
    }

    @Test public void removalAfterAFailedStopStillDeletesButRefusesAddingUntilRestart()throws Exception {
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var groups=groups(harness());
        groups.start();drainAll();
        var b=opened.get(1);
        b.create();
        b.main.close();
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVED,groups.notice());
        assertFalse(second.directory.exists());
        assertEquals(Set.of(0),inventory.slots());
        groups.add();drainAll();
        assertFalse(calls.contains("add"));
        assertEquals(LanGroups.ADD_RESTART,groups.notice());
    }

    @Test public void removalOfAnAlreadyClosedControllerRemovesDirectly()throws Exception {
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var groups=groups(harness());
        groups.start();drainAll();
        var b=opened.get(1);
        b.controller.close();b.drain();
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVED,groups.notice());
        assertFalse(second.directory.exists());
        groups.add();drainAll();
        assertNotNull(groups.controller(1));
    }

    @Test public void closingDuringRemovalStillFinishesTheRemoval()throws Exception {
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var a=harness();
        var groups=groups(a);
        groups.start();drainAll();
        groups.remove(1);
        work.drain();
        groups.close();
        drainAll();
        assertTrue(calls.contains("remove:1"));
        assertFalse(second.directory.exists());
        assertTrue(work.closed);
        assertTrue(a.work.closed);
    }

    @Test public void anErrorInsideTheRemovalStillAllowsAnotherTry()throws Exception {
        populate(0);inventory.reserve();GroupSlot second=populate(1);
        var groups=groups(harness());
        groups.start();drainAll();
        int[] errors={1};
        beforeRemove=()->{if(errors[0]-->0)throw new AssertionError("simulated Error");};
        groups.remove(1);
        try{drainAll();fail("the Error must reach the worker");}catch(AssertionError expected){assertEquals("simulated Error",expected.getMessage());}
        drainAll();
        groups.remove(1);drainAll();
        assertEquals(LanGroups.REMOVED,groups.notice());
        assertFalse(second.directory.exists());
    }

    @Test public void manualPortEqualToTheOtherGroupIsRefusedWithAFixedText()throws Exception {
        // 決定 B: 手で入れたポートがもう片方と同じなら断る。自分の今の値や違う値は通る。
        // Decision B: a manual port equal to the other group's is refused. The own current value or a different value passes.
        var f=harness();
        f.disk.takenPorts.add(50000);
        f.controller.setPort(50000);f.drain();
        assertTrue(f.ui.last.text.contains(LanController.PORT_TAKEN));
        assertNotEquals(50000,f.disk.port);
        int own=f.disk.port;
        f.controller.setPort(own);f.drain();
        assertTrue(f.ui.last.text.contains("ポートを保存しました"));
        f.controller.setPort(50001);f.drain();
        assertTrue(f.ui.last.text.contains("ポートを保存しました"));
        assertEquals(50001,f.disk.port);
    }

    @Test public void memoryShareCountsRunningGroupsIncludingTheOneBeingOpened()throws Exception {
        // 9 章の 39 b: メモリの上限は動いているグループの数で分ける。開いている途中の枠も数に入れる（その制御が分けた値で始まるように）。
        // Chapter 9 item 39 b: memory limits are split by the number of running groups. A slot being opened counts too (so its controller starts with the split value).
        populate(0);
        var a=harness();
        List<Integer> seen=new ArrayList<>();
        LanGroups[] holder={null};
        LanGroups.Controllers counting=slot->{seen.add(holder[0].share());return controllers.open(slot);};
        var groups=new LanGroups(a.controller,slots,counting,work,Runnable::run);holder[0]=groups;
        assertEquals(1,groups.share());
        groups.start();drainAll();
        assertEquals(1,groups.share());
        groups.add();drainAll();
        assertEquals(List.of(2),seen);
        assertEquals(2,groups.share());
        groups.remove(1);drainAll();
        assertEquals(1,groups.share());
    }

    @Test public void memoryShareAtStartCountsTheListedSecondGroup()throws Exception {
        populate(0);inventory.reserve();populate(1);
        List<Integer> seen=new ArrayList<>();
        LanGroups[] holder={null};
        LanGroups.Controllers counting=slot->{seen.add(holder[0].share());return controllers.open(slot);};
        var groups=new LanGroups(harness().controller,slots,counting,work,Runnable::run);holder[0]=groups;
        groups.start();drainAll();
        assertEquals(List.of(2),seen);assertEquals(2,groups.share());
    }

    @Test public void memoryShareFallsBackWhenTheSecondCannotOpen()throws Exception {
        populate(0);
        LanGroups.Controllers failing=slot->{throw new IllegalStateException("private detail");};
        var groups=new LanGroups(harness().controller,slots,failing,work,Runnable::run);
        groups.start();drainAll();groups.add();drainAll();
        assertEquals(1,groups.share());
        assertFalse(groups.leftover());
    }

    /**
     * 画面の代わり。どの制御が結ばれたか・見えているかを覚える。
     * <p>
     * A stand-in for the screen. Records which controller is attached and whether it is visible.
     */
    static final class FakeScreen implements GroupView.Screen {
        LanController attached;boolean visible;int detaches,hides;final List<String> texts=new ArrayList<>();long epoch=7;
        byte[] pixels,backupPixels,peerPixels;
        public void adminBackupQr(byte[] value){backupPixels=value;}
        public void peerQr(byte[] value){peerPixels=value;}
        public void attach(LanController controller){attached=controller;}
        public void detach(){attached=null;detaches++;}
        public void setVisible(boolean value){visible=value;}
        public void render(LanController.Status status){texts.add(status.text);}
        public void qr(byte[] value){pixels=value;}
        public void hideSensitive(){hides++;}
        public long screenEpoch(){return epoch;}
        public boolean foreground(){return visible;}
    }
    private static LanController.Status status(String text){
        return new LanController.Status(text,true,true,false,false,false,false,false,false,50000,false,false);
    }

    @Test public void groupViewAttachesTheSecondScreenOnlyWhileTheSecondGroupExists()throws Exception {
        populate(0);
        var a=harness();
        var first=new FakeScreen();var second=new FakeScreen();
        var view=new GroupView(first,second);
        GroupView.Proxy[] made={null};
        LanGroups.Controllers bound=slot->{var proxy=view.proxy();made[0]=proxy;var controller=controllers.open(slot);view.bind(controller,proxy);return controller;};
        var groups=new LanGroups(a.controller,slots,bound,work,Runnable::run);
        groups.start();drainAll();
        view.shown(true);view.refresh(groups);
        var choices=view.choices();
        assertFalse(choices.second);assertTrue(choices.add);assertFalse(choices.remove);assertEquals(0,choices.selected);
        assertTrue(first.visible);assertFalse(second.visible);
        // 2 つ目を選ぶことはできない（まだ無い）。
        // The second cannot be selected yet (it does not exist).
        view.select(1);assertEquals(0,view.choices().selected);
        // 足すと、2 つ目の画面に結ばれ、足した直後はその画面へ切り替わる。結ぶ前の表示は結んだときに出す。
        // After adding, the second screen is attached and selected right away. A render from before attaching is shown on attach.
        view.adding(groups);groups.add();drainAll();
        made[0].render(status("before"));
        assertTrue(second.texts.isEmpty());
        view.refresh(groups);
        assertSame(groups.controller(1),second.attached);
        assertEquals(List.of("before"),second.texts);
        choices=view.choices();
        assertTrue(choices.second);assertFalse(choices.add);assertTrue(choices.remove);assertEquals(1,choices.selected);
        assertFalse(first.visible);assertTrue(second.visible);
        assertEquals(7,made[0].screenEpoch());assertTrue(made[0].foreground());
        view.select(0);assertTrue(first.visible);assertFalse(second.visible);
        // 画面を閉じると、どちらも見えなくなる。
        // Closing the pane hides both.
        view.shown(false);assertFalse(first.visible);assertFalse(second.visible);
        view.shown(true);view.select(1);
        // 消すと外れ、1 つ目へ戻る。古い制御の表示と QR は画面へ届かず、画素は消す。
        // On erase it is detached and the first is selected again. Renders and QR codes from the old controller no longer reach the screen, and the pixels are wiped.
        groups.remove(1);drainAll();view.refresh(groups);
        assertNull(second.attached);assertEquals(1,second.detaches);
        assertEquals(0,view.choices().selected);assertTrue(first.visible);assertFalse(second.visible);
        assertFalse(view.choices().second);assertTrue(view.choices().add);
        assertEquals(LanGroups.REMOVED,view.choices().notice);
        made[0].render(status("late"));assertEquals(List.of("before"),second.texts);
        byte[] pixels={1,2,3};made[0].qr(pixels);
        assertNull(second.pixels);assertArrayEquals(new byte[3],pixels);
        assertFalse(made[0].foreground());
    }

    @Test public void groupViewOffersOnlyTheSecondEraseWhileTheInventoryIsBroken()throws Exception {
        populate(0);populate(1);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        var groups=groups(harness());
        groups.start();drainAll();view.refresh(groups);
        var choices=view.choices();
        assertFalse(choices.add);assertTrue(choices.remove);assertFalse(choices.second);
        assertEquals(LanGroups.UNREADABLE,choices.notice);
    }

    @Test public void groupViewKeepsTheEraseForALeftoverSlotAndRefusesAddingWhenUnopenable()throws Exception {
        populate(0);inventory.reserve();populate(1);
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        // 起動で開けなかった 2 つ目: 足すのも消すのも出さない（起動し直しを頼む）。
        // A second that failed to open at start: neither adding nor erasing is offered (a restart is asked).
        LanGroups.Controllers failing=slot->{throw new IllegalStateException("private detail");};
        var groups=new LanGroups(harness().controller,slots,failing,work,Runnable::run);
        groups.start();drainAll();view.refresh(groups);
        assertFalse(view.choices().add);assertFalse(view.choices().remove);
        assertEquals(LanGroups.UNOPENABLE,view.choices().notice);
    }

    @Test public void groupViewKeepsOfferingEraseAfterAFailedRemoval()throws Exception {
        populate(0);inventory.reserve();populate(1);
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        var groups=groups(harness());
        groups.start();drainAll();
        beforeRemove=()->{throw new IllegalStateException("private detail");};
        groups.remove(1);drainAll();view.refresh(groups);
        assertTrue(groups.leftover());
        assertFalse(view.choices().second);assertTrue(view.choices().remove);assertFalse(view.choices().add);
        assertEquals(LanGroups.REMOVE_FAILED,view.choices().notice);
    }

    @Test public void initialShareCoversTheFirstGroupStartingBeforeRecovery()throws Exception {
        // 1 つ目は立ち直りより先に同期を始める。起動のときに目録にある枠の数を先に渡し、立ち直りのあとで動いている数に直す。
        // The first group starts sync before recovery. The number of listed slots is passed at start and becomes the running count after recovery.
        populate(0);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        var groups=new LanGroups(harness().controller,slots,controllers,work,Runnable::run,2);
        assertEquals(2,groups.share());
        groups.start();drainAll();
        // 目録が読めず 2 つ目を開かなかったので、1 つ分に戻る。
        // The inventory was unreadable and the second did not open, so it goes back to one.
        assertEquals(1,groups.share());
        assertEquals(1,new LanGroups(harness().controller,slots,controllers,work,Runnable::run,0).share());
    }

    @Test public void productWiringGivesEachGroupItsOwnHubPortAndErasingTheSecondKeepsTheFirst()throws Exception {
        // 段 4 の組み込み: 2 つ目の制御にはハブの 2 つ目の口を渡す。2 つ目を消しても、1 つ目の口と本物の口は動いたまま。
        // Stage 4 wiring: the second controller gets the hub's second port. Erasing the second keeps the first port and the real port running.
        populate(0);
        var real=new CotHubTest.Real();var hub=new CotHub(real);
        Map<Integer,CotPort> ports=new HashMap<>();
        CotPort firstPort=hub.port(0);ports.put(0,firstPort);
        var a=new LanControllerHarness(null,firstPort);harnesses.add(a);
        LanGroups.Controllers wired=slot->{
            CotPort port=hub.port(slot.index);ports.put(slot.index,port);
            var harness=new LanControllerHarness(null,port);harnesses.add(harness);opened.put(slot.index,harness);return harness.controller;
        };
        var groups=new LanGroups(a.controller,slots,wired,work,Runnable::run);
        groups.start();drainAll();
        a.create();
        groups.add();drainAll();
        var b=opened.get(1);
        b.create();drainAll();
        assertEquals(1,real.starts);
        assertTrue(ports.get(0).ready());assertTrue(ports.get(1).ready());
        // 始める前の stop（今までと同じく、始めていなくても呼ぶ）は数えない。消去のあとに本物の口を止めないことを確かめる。
        // Stops before starting (called even when not started, as before) are not counted; this checks that erasing does not stop the real port.
        int stopsBefore=real.stops;
        groups.remove(1);drainAll();
        assertNull(groups.controller(1));
        assertFalse(ports.get(1).ready());
        assertTrue(ports.get(0).ready());assertTrue(real.active);assertEquals(stopsBefore,real.stops);
        assertTrue(a.ui.last.running);
    }

    @Test public void addIsDisabledRightAfterPressingUntilItsResultArrives()throws Exception {
        // 推奨 6: 「足す」は押したらすぐ押せなくする。2 回押しで「足せません」が残らない。
        // Recommendation 6: adding is disabled right after the press, so a double press never leaves "cannot add".
        populate(0);
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        var groups=groups(harness());
        groups.start();drainAll();view.refresh(groups);
        assertTrue(view.choices().add);
        view.adding(groups);groups.add();view.refresh(groups);
        // 作業スレッドが動く前でも、もう押せない。
        // It cannot be pressed even before the worker runs.
        assertFalse(view.choices().add);
        drainAll();view.refresh(groups);
        assertTrue(view.choices().second);assertEquals(1,view.choices().selected);
        assertNull(view.choices().notice);
    }

    @Test public void failedAddClearsTheSwitchFlagAndAllowsAddingAgain()throws Exception {
        // 軽微 13: 足すのに失敗したら、切り替えの印を下ろし、足すを押せるように戻す。あとで足せても勝手に切り替えない。
        // Minor 13: when adding fails, the switch flag is cleared and adding is allowed again. A later add does not switch by itself.
        populate(0);
        boolean[] fail={true};
        LanGroups.Controllers flaky=slot->{if(fail[0])throw new IllegalStateException("private detail");return controllers.open(slot);};
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        var groups=new LanGroups(harness().controller,slots,flaky,work,Runnable::run);
        groups.start();drainAll();view.refresh(groups);
        view.adding(groups);groups.add();drainAll();view.refresh(groups);
        assertEquals(LanGroups.ADD_REFUSED,view.choices().notice);
        assertTrue(view.choices().add);
        fail[0]=false;groups.add();drainAll();view.refresh(groups);
        assertTrue(view.choices().second);assertEquals(0,view.choices().selected);
    }

    @Test public void removingTheSecondClosesItsSecureWindowsAndWipesEveryQrKind()throws Exception {
        // 推奨 9: 2 つ目を外すと、その画面の秘密の窓を閉じる。外したあとの控えの QR とメンバーを探す QR の画素も消す。
        // Recommendation 9: removing the second group closes its screen's secure windows, and backup and peer QR pixels after removal are wiped too.
        populate(0);
        var first=new FakeScreen();var second=new FakeScreen();
        var view=new GroupView(first,second);
        GroupView.Proxy[] made={null};
        LanGroups.Controllers bound=slot->{var proxy=view.proxy();made[0]=proxy;var controller=controllers.open(slot);view.bind(controller,proxy);return controller;};
        var groups=new LanGroups(harness().controller,slots,bound,work,Runnable::run);
        groups.start();drainAll();view.shown(true);
        view.adding(groups);groups.add();drainAll();view.refresh(groups);
        int hides=second.hides;
        groups.remove(1);drainAll();view.refresh(groups);
        assertTrue(second.hides>hides);
        byte[] backup={4,5,6},peer={7,8,9};
        made[0].adminBackupQr(backup);made[0].peerQr(peer);
        assertNull(second.backupPixels);assertNull(second.peerPixels);
        assertArrayEquals(new byte[3],backup);assertArrayEquals(new byte[3],peer);
    }

    @Test public void closingGroupViewDropsKeptProxies()throws Exception {
        // 軽微 13: 閉じるときに、預かったままの Proxy を外して空にする。あとから画面へ何も渡さない。
        // Minor 13: on close, the kept proxies are detached and dropped. Nothing reaches the screen afterwards.
        var view=new GroupView(new FakeScreen(),new FakeScreen());
        var proxy=view.proxy();
        view.bind(harness().controller,proxy);proxy.render(status("kept"));
        view.close();
        byte[] pixels={1,2,3};proxy.qr(pixels);
        assertArrayEquals(new byte[3],pixels);
        assertFalse(proxy.foreground());
        var late=new FakeScreen();proxy.attach(late);assertTrue(late.texts.isEmpty());
    }

    @Test public void closingStopsTheFirstGroupAtOnceEvenWithWorkQueuedOnLanGroups()throws Exception {
        // 推奨 3: ATAK を閉じるとき、1 つ目は先に直接閉じる。LanGroups の作業スレッドに仕事が残っていても、すぐに止まる。
        // Recommendation 3: when ATAK closes, the first group is closed directly first. It stops at once even if work remains on the LanGroups worker.
        populate(0);
        var a=harness();
        var groups=groups(a);
        groups.start();
        LanGroups.closeAll(a.controller,groups);
        // LanGroups の作業スレッドはまだ動いていないが、1 つ目の作業スレッドはもう閉じた。
        // The LanGroups worker has not run yet, but the first group's worker is already closed.
        assertTrue(a.work.closed);
        drainAll();
        assertTrue(work.closed);
        // LanGroups を作れなかったとき（null）も、1 つ目は閉じる。2 回目の close は何もしない。
        // The first group is closed even without LanGroups (null). A second close does nothing.
        var b=harness();
        LanGroups.closeAll(b.controller,null);
        assertTrue(b.work.closed);
        b.controller.close();
    }
}
