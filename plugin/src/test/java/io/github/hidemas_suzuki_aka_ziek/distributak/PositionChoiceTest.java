// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import java.nio.file.*;
import java.util.Comparator;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * グループごとの「位置を送る／送らない」の選択を、枠の position.bin に保存する試験（DTAK-13 段 4。04 §8.4・9 章の 43）。
 * 保存・読み戻し・消去で消える・無いときは送る・壊れていたら送らない、を確かめる。
 * <p>
 * Tests saving each group's "send / do not send the position" choice in the slot's position.bin (DTAK-13 stage 4; 04 §8.4, chapter 9 item 43).
 * Checks saving, reading back, deletion by erasing, sending when missing, and not sending when damaged.
 */
public class PositionChoiceTest {
    private Path root;

    @Before public void setUp()throws Exception {root=Files.createTempDirectory("distributak-position-");}
    @After public void tearDown()throws Exception {
        try(var walk=Files.walk(root)){for(Path path:walk.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(path);}
    }

    /**
     * メモリの中の保存の口。
     * <p>
     * An in-memory storage.
     */
    private static final class Memory implements PositionChoice.Blob {
        byte[] value;boolean failRead;
        public boolean exists(){return value!=null;}
        public byte[] read()throws Exception{if(failRead)throw new java.io.IOException("read");return value.clone();}
        public void write(byte[] bytes){value=bytes.clone();}
    }

    @Test public void savedChoiceReadsBackAndMissingMeansSend()throws Exception {
        var blob=new Memory();
        // ファイルが無いときは「送る」。
        // A missing file means "send".
        assertEquals(PositionChoice.Reading.SEND,PositionChoice.load(blob));
        PositionChoice.save(blob,false);
        assertEquals(6,blob.value.length);
        assertEquals(PositionChoice.Reading.QUIET,PositionChoice.load(blob));
        PositionChoice.save(blob,true);
        assertEquals(PositionChoice.Reading.SEND,PositionChoice.load(blob));
        assertTrue(PositionChoice.Reading.SEND.sends());assertFalse(PositionChoice.Reading.QUIET.sends());
    }

    @Test public void damagedOrOtherVersionMeansDoNotSend(){
        // 壊れている・版が違う・読めないときは「送らない」（安全側）。
        // Damaged, a different version or unreadable means "do not send" (the safe side).
        byte[] good=PositionChoice.encode(true);
        byte[] magic=good.clone();magic[0]='X';
        byte[] version=good.clone();version[4]=2;
        byte[] value=good.clone();value[5]=2;
        byte[] longer=java.util.Arrays.copyOf(good,7);
        for(byte[] bytes:new byte[][]{magic,version,value,longer,new byte[0],java.util.Arrays.copyOf(good,5)})
            assertEquals(PositionChoice.Reading.UNREADABLE,PositionChoice.decode(bytes));
        assertFalse(PositionChoice.Reading.UNREADABLE.sends());
        var blob=new Memory();blob.value=good;blob.failRead=true;
        assertEquals(PositionChoice.Reading.UNREADABLE,PositionChoice.load(blob));
    }

    @Test public void erasingTheRecordsDeletesThePositionFile()throws Exception {
        // 1 つ目の消去と立ち直り（StoreFiles.deleteRecords）で、position.bin と書きかけの残りも消える。
        // The first group's erase and its recovery (StoreFiles.deleteRecords) delete position.bin and its leftovers too.
        File directory=root.resolve("slot").toFile();assertTrue(directory.mkdirs());
        for(String name:new String[]{PositionChoice.FILE,PositionChoice.FILE+".bak",PositionChoice.FILE+".new"})
            Files.write(new File(directory,name).toPath(),PositionChoice.encode(false));
        StoreFiles.deleteRecords(directory,file->{});
        for(String name:new String[]{PositionChoice.FILE,PositionChoice.FILE+".bak",PositionChoice.FILE+".new"})
            assertFalse(name,new File(directory,name).exists());
    }

    @Test public void resumingAnEraseOfTheFirstSlotDeletesThePositionFile()throws Exception {
        // 消去の途中で止まった 1 つ目の枠は、次の起動の立ち直り（GroupFiles.resume）で position.bin も消す。
        // A first slot whose erase stopped midway also loses position.bin in the recovery at the next start (GroupFiles.resume).
        var keys=new GroupInventoryTest.Disk(root.toFile());
        GroupSlot slot=GroupSlot.of(root.toFile(),0);
        assertTrue(slot.directory.mkdirs());
        Files.write(new File(slot.directory,PositionChoice.FILE).toPath(),PositionChoice.encode(false));
        Files.write(new File(slot.directory,"erase.pending").toPath(),new byte[]{1});
        GroupFiles.resume(slot,keys,keys,file->{});
        assertFalse(new File(slot.directory,PositionChoice.FILE).exists());
        assertTrue(new File(slot.directory,"erased.bin").exists());
    }

    @Test public void removingTheSecondSlotDeletesThePositionFile()throws Exception {
        // 2 つ目の消去（枠ごと外す）では、position.bin もディレクトリと一緒に消える。
        // Erasing the second group (removing the whole slot) deletes position.bin together with the directory.
        var keys=new GroupInventoryTest.Disk(root.toFile());
        var inventory=new GroupInventory(root.toFile(),keys);
        inventory.reserve();
        GroupSlot slot=GroupSlot.of(root.toFile(),1);
        Files.createDirectories(slot.directory.toPath());
        Files.write(new File(slot.directory,"state.bin").toPath(),new byte[]{1});
        Files.write(new File(slot.directory,PositionChoice.FILE).toPath(),PositionChoice.encode(false));
        inventory.remove(1,keys,keys,file->{},()->{},()->{});
        assertFalse(new File(slot.directory,PositionChoice.FILE).exists());
        assertFalse(slot.directory.exists());
    }

    @Test public void controllerReadsSavesAndErasesTheChoiceThroughTheHub()throws Exception {
        // 制御は、保存を開くときに読み、選び直すと保存してからハブへ渡し、消去すると「送る」に戻す。
        // The controller reads the choice when it opens the store, saves before passing a new choice to the hub, and goes back to "send" on erase.
        var real=new CotHubTest.Real();var hub=new CotHub(real);
        LanControllerHarness.Disk disk;
        try(var node=new LanControllerHarness(null,hub.port(0))){
            // 未所属では選べない（選んでも消去や作成の失敗で消えるため）。
            // It cannot be chosen without a group (the choice would be lost by erasing or a failed creation).
            assertFalse(node.ui.last.positionChoice);
            node.controller.sendPosition(false);node.drain();
            assertTrue(node.ui.last.text.contains(LanController.POSITION_UNAVAILABLE));
            assertNull(node.disk.position);assertTrue(hub.sendsPosition(0));
            node.create();
            assertTrue(node.ui.last.positionChoice);assertTrue(node.ui.last.position);
            assertTrue(node.ui.last.text.contains(LanController.POSITION_SENDING));
            node.controller.sendPosition(false);node.drain();
            assertEquals(PositionChoice.Reading.QUIET,PositionChoice.decode(node.disk.position));
            assertFalse(hub.sendsPosition(0));assertFalse(node.ui.last.position);
            assertTrue(node.ui.last.text.contains(LanController.POSITION_QUIET));
            assertTrue(node.ui.last.running);
            disk=node.disk;
        }
        // 起動し直すと、ハブの値によらず保存から読む。
        // After a restart the choice is read from storage, whatever the hub held.
        hub.sendPosition(0,true);
        try(var node=new LanControllerHarness(disk,hub.port(0))){
            assertFalse(hub.sendsPosition(0));assertFalse(node.ui.last.position);
            // 消去すると position.bin が消え、「送る」に戻る。
            // Erasing deletes position.bin and goes back to "send".
            node.controller.erase();node.drain();
            assertNull(disk.position);assertTrue(hub.sendsPosition(0));
            assertFalse(node.ui.last.positionChoice);
        }
    }

    @Test public void failedSaveKeepsThePreviousChoiceWithoutStopping()throws Exception {
        // 保存に失敗したら、前の選択のまま固定文を出す。通信は止めない。
        // If saving fails, the previous choice stays and a fixed text is shown. The network keeps running.
        var real=new CotHubTest.Real();var hub=new CotHub(real);
        try(var node=new LanControllerHarness(null,hub.port(0))){
            node.create();
            node.disk.failPosition=true;
            node.controller.sendPosition(false);node.drain();
            assertTrue(node.ui.last.text.contains(LanController.POSITION_SAVE_FAILED));
            assertTrue(hub.sendsPosition(0));assertTrue(node.ui.last.position);assertTrue(node.ui.last.running);
            assertNull(node.disk.position);
        }
    }

    @Test public void damagedFileDoesNotSendUntilChosenAgain()throws Exception {
        // 壊れた position.bin は「送らない」とし、固定文で選び直しを頼む。選び直せば直る。
        // A damaged position.bin means "do not send", with a fixed text asking to choose again. Choosing again repairs it.
        var real=new CotHubTest.Real();var hub=new CotHub(real);
        LanControllerHarness.Disk disk;
        try(var node=new LanControllerHarness(null,hub.port(0))){node.create();disk=node.disk;}
        disk.position=new byte[]{1,2,3};
        try(var node=new LanControllerHarness(disk,hub.port(0))){
            assertFalse(hub.sendsPosition(0));assertFalse(node.ui.last.position);
            assertTrue(node.ui.last.text.contains(PositionChoice.UNREADABLE));
            node.controller.sendPosition(true);node.drain();
            assertTrue(hub.sendsPosition(0));assertEquals(PositionChoice.Reading.SEND,PositionChoice.decode(disk.position));
            assertFalse(node.ui.last.text.contains(PositionChoice.UNREADABLE));
        }
    }
}
