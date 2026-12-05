// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * LanController が使う保存の口を、1 つのグループの枠に結ぶことを確かめる（04 §8.4）。
 * 1 つ目の枠では今と同じく開いて消去し、2 つ目の枠はその枠だけを開き、1 つ目の消去に届かない。
 * <p>
 * Checks that the store interface used by LanController is bound to one group slot (04 §8.4).
 * The first slot opens and erases as today; the second slot opens only that slot and never reaches the first slot's erase.
 */
public class GroupStoresTest {
    private static final File ROOT=new File("/data/no_backup");

    /**
     * 呼ばれた枠と順を覚える偽の開き口と消去口。
     * <p>
     * A fake opener and eraser that record the slots and order of calls.
     */
    private static final class Calls {
        final List<String> log=new ArrayList<>();
        final LanControllerHarness.Disk disk=new LanControllerHarness.Disk(50000);
        final GroupStores.Opener opener=slot->{log.add("open:"+slot.index+":"+slot.directory.getName());return disk;};
        final GroupStores.FirstEraser eraser=(slot,stop,wipe)->{log.add("erase:"+slot.index);stop.run();wipe.run();return disk;};
    }

    @Test public void firstSlotOpensAndErasesAsToday()throws Exception {
        Calls calls=new Calls();
        GroupStores stores=new GroupStores(GroupSlot.of(ROOT,0),calls.opener,calls.eraser);
        assertSame(calls.disk,stores.open());
        List<String> steps=new ArrayList<>();
        assertSame(calls.disk,stores.erase(()->steps.add("stop"),()->steps.add("wipe")));
        assertEquals(List.of("open:0:distributak","erase:0"),calls.log);
        assertEquals(List.of("stop","wipe"),steps);
        assertEquals(0,stores.slot.index);
    }

    @Test public void secondSlotOpensOnlyItsOwnSlot()throws Exception {
        Calls calls=new Calls();
        GroupStores stores=new GroupStores(GroupSlot.of(ROOT,1),calls.opener,calls.eraser);
        assertSame(calls.disk,stores.open());
        // 1 つ目の枠（distributak）には触れない。
        // The first slot (distributak) is not touched.
        assertEquals(List.of("open:1:distributak-slot1"),calls.log);
    }

    @Test public void secondSlotEraseIsRefusedWithoutReachingTheFirstSlot() {
        Calls calls=new Calls();
        GroupStores stores=new GroupStores(GroupSlot.of(ROOT,1),calls.opener,calls.eraser);
        List<String> steps=new ArrayList<>();
        // 2 つ目の消去（枠ごと外す。9 章の 35）は LanGroups.remove が行うので、ここでは断る。1 つ目を消してはならない。
        // Erasing the second slot (removing the whole slot, chapter 9 item 35) is done by LanGroups.remove, so it is refused here. The first slot must not be erased.
        UnsupportedOperationException error=assertThrows(UnsupportedOperationException.class,
                ()->stores.erase(()->steps.add("stop"),()->steps.add("wipe")));
        assertTrue(calls.log.isEmpty());
        assertTrue(steps.isEmpty());
        // 文は固定で、保存先や別名を含まない。
        // The text is fixed and does not contain the directory or alias.
        assertFalse(error.getMessage().contains("distributak"));
    }

    @Test public void slotAndHandlersAreRequired() {
        Calls calls=new Calls();
        assertThrows(NullPointerException.class,()->new GroupStores(null,calls.opener,calls.eraser));
        assertThrows(NullPointerException.class,()->new GroupStores(GroupSlot.of(ROOT,0),null,calls.eraser));
        assertThrows(NullPointerException.class,()->new GroupStores(GroupSlot.of(ROOT,0),calls.opener,null));
    }
}
