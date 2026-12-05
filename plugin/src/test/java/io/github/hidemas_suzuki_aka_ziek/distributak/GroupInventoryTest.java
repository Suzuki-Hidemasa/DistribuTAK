// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * グループの目録・枠ごとの消去・途中で止まったときの立ち直りを、実物の一時ディレクトリと偽の Keystore で確かめる（04 §8.4）。
 * <p>
 * Checks the group inventory, per-slot erase, and recovery after an interruption with a real temporary directory and a fake Keystore (04 §8.4).
 */
public class GroupInventoryTest {
    /**
     * 決めた歩数で止まる偽の操作。
     * <p>
     * Fake operations that stop at a chosen step.
     */
    static final class Disk implements GroupFiles.Markers,GroupFiles.Keys,GroupInventory.Blob {
        final Set<String> aliases=new HashSet<>();
        final File inventory;
        int step,crash=-1;
        Disk(File root){inventory=new File(root,GroupInventory.FILE);}
        void checkpoint(){if(step++==crash)throw new AssertionError("simulated process death");}
        public boolean exists(File base){return base.exists()||new File(base+".bak").exists();}
        // 印と鍵は、操作を終えた直後に止まる（StoreRecoveryTest と同じ境界）。
        // Markers and keys stop right after the operation (the same boundary as StoreRecoveryTest).
        public void mark(File base)throws IOException{Files.write(base.toPath(),new byte[]{1});checkpoint();}
        public void delete(File base)throws IOException{StoreFiles.remove(base);checkpoint();}
        public void delete(String alias){aliases.remove(alias);checkpoint();}
        public boolean exists(){return inventory.exists();}
        public byte[] read()throws IOException{return Files.readAllBytes(inventory.toPath());}
        public void write(byte[] bytes)throws IOException{
            checkpoint();
            Path temporary=new File(inventory+".new").toPath();
            Files.write(temporary,bytes);
            Files.move(temporary,inventory.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private Path root;
    private Disk disk;
    private GroupInventory inventory;

    @Before public void setUp()throws IOException {
        root=Files.createTempDirectory("distributak-groups-");
        disk=new Disk(root.toFile());
        inventory=new GroupInventory(root.toFile(),disk);
    }
    @After public void tearDown()throws IOException {
        try(var walk=Files.walk(root)){for(Path path:walk.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(path);}
    }

    private static final String[] RECORDS={"state.bin","settings.bin","sync.bin","external.bin","stop-marker.bin","management-1.bin"};

    /**
     * 枠に、保存済みのグループの記録と鍵を置く。
     * <p>
     * Places the records and key of a saved group in a slot.
     */
    private GroupSlot populate(int index)throws IOException {
        GroupSlot slot=GroupSlot.of(root.toFile(),index);
        Files.createDirectories(slot.directory.toPath());
        for(String name:RECORDS)Files.write(slot.directory.toPath().resolve(name),new byte[]{(byte)(index+1),2,3});
        Files.createDirectories(slot.directory.toPath().resolve("sync-cache"));
        Files.write(slot.directory.toPath().resolve("sync-cache").resolve("cold-1.bin"),new byte[]{4});
        disk.aliases.add(slot.alias);
        return slot;
    }
    private Map<String,byte[]> snapshot(GroupSlot slot)throws IOException {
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
    private void assertGone(GroupSlot slot)throws Exception {
        assertFalse(slot.directory.exists());
        assertFalse(disk.aliases.contains(slot.alias));
        assertFalse(inventory.slots().contains(slot.index));
    }

    @Test public void legacyStoreIsTheFirstGroupWithoutWritingTheInventory()throws Exception {
        // 目録の無い今の端末は、1 つ目のグループだけを持つと読む。立ち直りは何も変えず、目録も書かない。
        // A current device without an inventory is read as holding only the first group. Recovery changes nothing and writes no inventory.
        GroupSlot first=populate(0);
        var before=snapshot(first);
        assertEquals(Set.of(0),inventory.slots());
        inventory.recover(disk,disk,file->{});
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        assertFalse(new File(root.toFile(),GroupInventory.FILE).exists());
        assertEquals(0,disk.step);
    }

    @Test public void reserveWritesTheInventoryBeforeTheDirectoryAndStopsAtTheLimit()throws Exception {
        populate(0);
        GroupSlot second=inventory.reserve();
        assertEquals(1,second.index);
        assertEquals(Set.of(0,1),inventory.slots());
        assertFalse(second.directory.exists());
        // 上限は 2 つ。3 つ目は断り、目録は変えない。
        // The limit is two. A third one is refused and the inventory is unchanged.
        assertThrows(SecurityException.class,()->inventory.reserve());
        assertEquals(Set.of(0,1),inventory.slots());
        assertThrows(SecurityException.class,()->inventory.remove(0,disk,disk,file->{},()->{},()->{}));
    }

    @Test public void erasingTheSecondGroupKeepsTheFirstAtEveryStep()throws Exception {
        for(int at=0;;at++) {
            tearDown();setUp();
            GroupSlot first=populate(0);
            inventory.reserve();
            GroupSlot second=populate(1);
            var before=snapshot(first);
            disk.step=0;disk.crash=at;
            boolean stopped;
            try{inventory.remove(1,disk,disk,file->{},()->{},()->{});stopped=false;}
            catch(AssertionError e){stopped=true;}
            disk.crash=-1;
            // 止まったら、次の起動の立ち直りで消し終える。
            // If stopped, the recovery at the next start finishes the removal.
            if(stopped)inventory.recover(disk,disk,file->{});
            assertGone(second);
            assertSameFiles(before,snapshot(first));
            assertTrue(disk.aliases.contains(first.alias));
            assertEquals(Set.of(0),inventory.slots());
            if(!stopped)break;
            assertTrue("steps are bounded",at<64);
        }
    }

    @Test public void erasingTheFirstGroupKeepsTheSecondAtEveryStep()throws Exception {
        for(int at=0;;at++) {
            tearDown();setUp();
            GroupSlot first=populate(0);
            inventory.reserve();
            GroupSlot second=populate(1);
            var before=snapshot(second);
            disk.step=0;disk.crash=at;
            boolean stopped;
            var target=GroupFiles.target(first,disk,disk,file->{},()->{},()->{},false);
            try{StoreRecovery.erase(target);stopped=false;}
            catch(AssertionError e){stopped=true;}
            disk.crash=-1;
            if(stopped)GroupFiles.resume(first,disk,disk,file->{});
            // 1 つ目は今と同じく「消去済み」になり、枠は残る。2 つ目の記録・鍵・目録は変わらない。
            // The first becomes "erased" as today and keeps its slot. The second's records, key, and inventory are unchanged.
            for(String name:RECORDS)assertFalse(name,new File(first.directory,name).exists());
            assertTrue(new File(first.directory,"erased.bin").exists());
            assertFalse(disk.aliases.contains(first.alias));
            assertSameFiles(before,snapshot(second));
            assertTrue(disk.aliases.contains(second.alias));
            assertEquals(Set.of(0,1),inventory.slots());
            inventory.recover(disk,disk,file->{});
            assertSameFiles(before,snapshot(second));
            assertEquals(Set.of(0,1),inventory.slots());
            if(!stopped)break;
            assertTrue("steps are bounded",at<64);
        }
    }

    @Test public void stopBeforeTheEraseMarkerKeepsBothGroups()throws Exception {
        // 消去の印を書く前に止まったら、消去は始まっていない。両方のグループが残る。
        // Stopping before the erase marker is written means the erase never started. Both groups remain.
        GroupSlot first=populate(0);
        inventory.reserve();
        GroupSlot second=populate(1);
        var firstBefore=snapshot(first);
        var secondBefore=snapshot(second);
        GroupFiles.Markers failing=new GroupFiles.Markers(){
            public boolean exists(File base){return disk.exists(base);}
            public void mark(File base){throw new AssertionError("simulated process death");}
            public void delete(File base)throws IOException{disk.delete(base);}
        };
        assertThrows(AssertionError.class,()->inventory.remove(1,failing,disk,file->{},()->{},()->{}));
        assertThrows(AssertionError.class,()->StoreRecovery.erase(GroupFiles.target(first,failing,disk,file->{},()->{},()->{},false)));
        inventory.recover(disk,disk,file->{});
        GroupFiles.resume(first,disk,disk,file->{});
        assertSameFiles(firstBefore,snapshot(first));
        assertSameFiles(secondBefore,snapshot(second));
        assertEquals(Set.of(first.alias,second.alias),disk.aliases);
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void interruptedAddIsUndoneAtTheNextStart()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        // 目録を書く前に止まったら、何も残らない。
        // Stopping before the inventory is written leaves nothing.
        disk.crash=0;
        assertThrows(AssertionError.class,()->inventory.reserve());
        disk.crash=-1;
        assertEquals(Set.of(0),inventory.slots());
        // 目録を書いたあと、ディレクトリを作る前に止まった。
        // Stopped after writing the inventory and before creating the directory.
        GroupSlot second=inventory.reserve();
        inventory.recover(disk,disk,file->{});
        assertGone(second);
        // 設定と鍵を作り、初回の保存の途中（initial.pending）で止まった。
        // Created the settings and key, then stopped during the first save (initial.pending).
        second=inventory.reserve();
        Files.createDirectories(second.directory.toPath());
        Files.write(second.directory.toPath().resolve("settings.bin"),new byte[]{1});
        Files.write(second.directory.toPath().resolve("state.bin"),new byte[]{1});
        Files.write(second.directory.toPath().resolve("initial.pending"),new byte[]{1});
        disk.aliases.add(second.alias);
        inventory.recover(disk,disk,file->{});
        assertGone(second);
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        // 保存まで済んだ 2 つ目は、立ち直りで消さない。
        // A second group whose save completed is not removed by recovery.
        inventory.reserve();
        GroupSlot kept=populate(1);
        var keptBefore=snapshot(kept);
        inventory.recover(disk,disk,file->{});
        assertSameFiles(keptBefore,snapshot(kept));
        assertTrue(disk.aliases.contains(kept.alias));
        assertEquals(Set.of(0,1),inventory.slots());
    }

    @Test public void recoveryStoppedAtEveryStepFinishesLater()throws Exception {
        for(int at=0;;at++) {
            tearDown();setUp();
            GroupSlot first=populate(0);
            var before=snapshot(first);
            GroupSlot second=inventory.reserve();
            Files.createDirectories(second.directory.toPath());
            Files.write(second.directory.toPath().resolve("settings.bin"),new byte[]{1});
            disk.aliases.add(second.alias);
            disk.step=0;disk.crash=at;
            boolean stopped;
            try{inventory.recover(disk,disk,file->{});stopped=false;}
            catch(AssertionError e){stopped=true;}
            disk.crash=-1;
            if(stopped)inventory.recover(disk,disk,file->{});
            assertGone(second);
            assertSameFiles(before,snapshot(first));
            if(!stopped)break;
            assertTrue("steps are bounded",at<64);
        }
    }

    @Test public void brokenInventoryIsRefusedWithoutDeletingAnything()throws Exception {
        GroupSlot first=populate(0);
        inventory.reserve();
        GroupSlot second=populate(1);
        var firstBefore=snapshot(first);
        var secondBefore=snapshot(second);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        // 読めない目録を「無い」と読むと、生きている 2 つ目を消してしまう。断って何も消さない。
        // Reading a broken inventory as absent would delete a live second group. Refuse and delete nothing.
        assertThrows(SecurityException.class,()->inventory.slots());
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        assertThrows(SecurityException.class,()->inventory.reserve());
        assertSameFiles(firstBefore,snapshot(first));
        assertSameFiles(secondBefore,snapshot(second));
        assertEquals(Set.of(first.alias,second.alias),disk.aliases);
    }

    @Test public void inventoryFormatIsCheckedStrictly()throws Exception {
        byte[] valid=GroupInventory.encode(Set.of(0,1));
        assertEquals(Set.of(0,1),GroupInventory.decode(valid));
        assertEquals(Set.of(0),GroupInventory.decode(GroupInventory.encode(Set.of(0))));
        // 1 つ目の無い目録・上限を超えた枠・長さや版の違いは断る。
        // An inventory without the first slot, slots beyond the limit, or a wrong length or version are refused.
        byte[] noFirst=valid.clone();noFirst[noFirst.length-1]=2;
        assertThrows(SecurityException.class,()->GroupInventory.decode(noFirst));
        byte[] beyond=valid.clone();beyond[beyond.length-1]=5;
        assertThrows(SecurityException.class,()->GroupInventory.decode(beyond));
        byte[] version=valid.clone();version[4]=2;
        assertThrows(SecurityException.class,()->GroupInventory.decode(version));
        assertThrows(SecurityException.class,()->GroupInventory.decode(Arrays.copyOf(valid,valid.length+1)));
        assertThrows(SecurityException.class,()->GroupInventory.encode(Set.of(1)));
    }

    @Test public void emptyAndShortInventoriesAreRefused()throws Exception {
        GroupSlot first=populate(0);
        inventory.reserve();
        GroupSlot second=populate(1);
        var secondBefore=snapshot(second);
        byte[] valid=GroupInventory.encode(Set.of(0,1));
        // 0 バイトと 1 バイト足りない目録は、どちらも「無い」と読まずに断る。
        // Zero-byte and one-byte-short inventories are both refused, not read as absent.
        for(byte[] broken:new byte[][]{new byte[0],Arrays.copyOf(valid,valid.length-1)}) {
            assertThrows(SecurityException.class,()->GroupInventory.decode(broken));
            Files.write(root.resolve(GroupInventory.FILE),broken);
            assertThrows(SecurityException.class,()->inventory.slots());
            assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
            assertSameFiles(secondBefore,snapshot(second));
            assertEquals(Set.of(first.alias,second.alias),disk.aliases);
        }
    }

    @Test public void firstSlotOpensEvenWhenRecoveryRefuses()throws Exception {
        // 立ち直りが断っても（壊れた目録・目録に無い枠）、1 つ目は目録を読まずに開ける。2 つ目は開かない。
        // Even when recovery refuses (a broken inventory, or a slot missing from it), the first slot opens without reading the inventory. The second does not.
        GroupSlot first=populate(0);
        GroupSlot stray=populate(1);
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        inventory.admit(first);
        assertThrows(SecurityException.class,()->inventory.admit(stray));
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        inventory.admit(first);
        assertThrows(SecurityException.class,()->inventory.admit(stray));
        // 1 つ目の立ち直りと「使える保存か」も目録を読まない。
        // The first slot's recovery and the usable-save check do not read the inventory either.
        GroupFiles.resume(first,disk,disk,file->{});
        assertTrue(GroupFiles.usable(first,disk));
        assertEquals(first.alias,GroupSlot.verify(root.toFile(),0,first.directory,first.alias).alias);
    }

    @Test public void failedOpenDropsTheReservedSlot()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        // 開く途中（ディレクトリと設定を作ったあと）で失敗したら、枠を消して目録から外す。
        // If opening fails midway (after creating the directory and settings), the slot is deleted and dropped from the inventory.
        GroupSlot[] opened=new GroupSlot[1];
        IOException failure=assertThrows(IOException.class,()->inventory.add(slot->{
            opened[0]=slot;
            Files.createDirectories(slot.directory.toPath());
            Files.write(slot.directory.toPath().resolve("settings.bin"),new byte[]{1});
            disk.aliases.add(slot.alias);
            throw new IOException("open failed");
        },disk,disk,file->{}));
        assertEquals("open failed",failure.getMessage());
        assertGone(opened[0]);
        assertEquals(Set.of(0),inventory.slots());
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        // 開けたときは目録に残る。
        // When opening succeeds, the slot stays listed.
        GroupSlot kept=inventory.add(slot->slot,disk,disk,file->{});
        assertEquals(Set.of(0,kept.index),inventory.slots());
    }

    @Test public void recoveryFinishesARemovalStoppedInsideTheTree()throws Exception {
        // 消去を終えて、ディレクトリを消す途中で止まった。どこで止まっても、次の起動で消し終える。
        // The erase finished and the process stopped while deleting the directory. Wherever it stopped, the next start finishes.
        for(int deleted=0;;deleted++) {
            tearDown();setUp();
            GroupSlot first=populate(0);
            var before=snapshot(first);
            inventory.reserve();
            GroupSlot second=populate(1);
            StoreRecovery.erase(GroupFiles.target(second,disk,disk,file->{},()->{},()->{},false));
            List<Path> left;
            try(var walk=Files.walk(second.directory.toPath())){left=walk.sorted(Comparator.reverseOrder()).toList();}
            // ディレクトリそのものは最後の 1 つ。ここで止まるまでに消えた分を消す。
            // The directory itself is the last one. Delete what was gone before the stop.
            if(deleted>=left.size())break;
            for(Path path:left.subList(0,deleted))Files.delete(path);
            assertEquals(Set.of(0,1),inventory.slots());
            inventory.recover(disk,disk,file->{});
            assertGone(second);
            assertSameFiles(before,snapshot(first));
            assertTrue(disk.aliases.contains(first.alias));
        }
    }

    /**
     * シンボリックリンクを作る。作れない環境（権限の無い Windows など）では飛ばさずに失敗させる。
     * <p>
     * Creates a symbolic link. In an environment that cannot create one (such as Windows without the privilege), fails instead of skipping.
     */
    private static void link(Path link,Path target)throws IOException {
        try{Files.createSymbolicLink(link,target);}
        catch(UnsupportedOperationException|IOException e){throw new AssertionError("シンボリックリンクを作れないため、リンクの試験ができません: "+e,e);}
    }

    @Test public void linkedSecondSlotIsRefusedWithoutTouchingTheFirst()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        inventory.reserve();
        GroupSlot second=GroupSlot.of(root.toFile(),1);
        // 2 つ目の枠が ../distributak（1 つ目）へのリンク。外すときも立ち直りでも、たどらずに断る。
        // The second slot is a link to ../distributak (the first). Both removal and recovery refuse without following it.
        link(second.directory.toPath(),Paths.get("distributak"));
        disk.aliases.add(second.alias);
        assertThrows(SecurityException.class,()->inventory.remove(1,disk,disk,file->{},()->{},()->{}));
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        assertThrows(SecurityException.class,()->GroupSlot.verify(root.toFile(),1,second.directory,second.alias));
        assertThrows(SecurityException.class,()->second.checked());
        assertSameFiles(before,snapshot(first));
        assertFalse(new File(first.directory,"erase.pending").exists());
        assertTrue(disk.aliases.contains(first.alias));
        assertEquals(Set.of(0,1),inventory.slots());
        assertTrue(Files.isSymbolicLink(second.directory.toPath()));
        // 1 つ目は今までどおり開ける。
        // The first slot still opens as before.
        inventory.admit(first);
        GroupSlot.verify(root.toFile(),0,first.directory,first.alias);
    }

    @Test public void linksInsideTheSecondSlotAreDeletedWithoutFollowing()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        inventory.reserve();
        GroupSlot second=populate(1);
        Path inside=second.directory.toPath();
        // 中身のディレクトリ・ファイルが 1 つ目を指すリンク、行き先の無いリンク。リンク自体だけを消す。
        // A directory link and a file link to the first slot, and a dangling link. Only the links themselves are deleted.
        link(inside.resolve("linked-dir"),Paths.get("..","distributak"));
        link(inside.resolve("sync-cache").resolve("linked-file"),Paths.get("..","..","distributak","state.bin"));
        link(inside.resolve("dangling"),Paths.get("..","missing"));
        inventory.remove(1,disk,disk,file->{},()->{},()->{});
        assertGone(second);
        assertFalse(Files.exists(inside,LinkOption.NOFOLLOW_LINKS));
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        assertEquals(Set.of(0),inventory.slots());
    }

    @Test public void unknownSlotDirectoryIsRefusedWithoutDeleting()throws Exception {
        GroupSlot first=populate(0);
        // 目録に無い 2 つ目のディレクトリ（目録の無い端末）は、消さずに断る。
        // A second directory missing from the inventory (on a device without one) is refused, not deleted.
        GroupSlot stray=populate(1);
        var before=snapshot(stray);
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        assertThrows(SecurityException.class,()->inventory.reserve());
        assertSameFiles(before,snapshot(stray));
        assertTrue(disk.aliases.contains(stray.alias));
        assertTrue(disk.aliases.contains(first.alias));
        assertFalse(new File(root.toFile(),GroupInventory.FILE).exists());
    }

    @Test public void resetRemovesABrokenSecondGroupAndKeepsTheFirstAtEveryStep()throws Exception {
        // 目録が壊れたとき、利用者が 2 つ目の消去を押すと、2 つ目の枠だけを消して目録を 1 つ目だけに書き直す（9 章の 38）。
        // When the inventory is broken and the user presses erase for the second group, only the second slot is deleted and the inventory is rewritten to the first only (chapter 9 item 38).
        for(int at=0;;at++) {
            tearDown();setUp();
            GroupSlot first=populate(0);
            GroupSlot second=populate(1);
            Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
            var before=snapshot(first);
            disk.step=0;disk.crash=at;
            boolean stopped;
            try{inventory.reset(disk,disk,file->{});stopped=false;}
            catch(AssertionError e){stopped=true;}
            disk.crash=-1;
            // 止まったら、利用者がもう一度押して消し終える。
            // If stopped, the user presses it again to finish.
            if(stopped)inventory.reset(disk,disk,file->{});
            assertGone(second);
            assertSameFiles(before,snapshot(first));
            assertTrue(disk.aliases.contains(first.alias));
            assertEquals(Set.of(0),inventory.slots());
            inventory.recover(disk,disk,file->{});
            if(!stopped)break;
            assertTrue("steps are bounded",at<64);
        }
    }

    @Test public void resetRemovesASlotMissingFromTheInventory()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        GroupSlot stray=populate(1);
        assertThrows(SecurityException.class,()->inventory.recover(disk,disk,file->{}));
        inventory.reset(disk,disk,file->{});
        assertGone(stray);
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        // 消したあとは立ち直りが通る。
        // After the reset, recovery passes.
        inventory.recover(disk,disk,file->{});
        assertEquals(Set.of(0),inventory.slots());
    }

    @Test public void resetRefusesALinkedSlotAndASlotBeyondTheLimitWithoutDeleting()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        GroupSlot second=GroupSlot.of(root.toFile(),1);
        link(second.directory.toPath(),Paths.get("distributak"));
        disk.aliases.add(second.alias);
        Files.write(root.resolve(GroupInventory.FILE),new byte[]{1,2,3});
        assertThrows(SecurityException.class,()->inventory.reset(disk,disk,file->{}));
        assertTrue(Files.isSymbolicLink(second.directory.toPath()));
        assertTrue(disk.aliases.contains(second.alias));
        Files.delete(second.directory.toPath());
        // 上限の外の枠（新しい版の名残など）は、何も消さずに断る。
        // A slot beyond the limit (such as one left by a newer version) is refused without deleting anything.
        Path beyond=root.resolve("distributak-slot"+GroupSlot.MAX_GROUPS);
        Files.createDirectories(beyond);
        Files.write(beyond.resolve("state.bin"),new byte[]{9});
        assertThrows(SecurityException.class,()->inventory.reset(disk,disk,file->{}));
        assertTrue(Files.exists(beyond.resolve("state.bin")));
        assertTrue(disk.aliases.contains(second.alias));
        assertArrayEquals(new byte[]{1,2,3},Files.readAllBytes(root.resolve(GroupInventory.FILE)));
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
    }

    @Test public void resetWithoutASecondGroupLeavesTheFirstAsItIs()throws Exception {
        GroupSlot first=populate(0);
        var before=snapshot(first);
        inventory.reset(disk,disk,file->{});
        assertSameFiles(before,snapshot(first));
        assertTrue(disk.aliases.contains(first.alias));
        assertEquals(Set.of(0),inventory.slots());
    }
}
