// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * グループの枠から保存先と Keystore の別名を導く規則を確かめる（04 §8.4）。
 * <p>
 * Checks the rule that derives the storage directory and the Keystore alias from a group slot (04 §8.4).
 */
public class GroupSlotTest {
    private static final File ROOT=new File("/data/no_backup");

    @Test public void firstSlotKeepsTheLegacyDirectoryAndAlias() {
        // 1 つ目は、複数のグループより前の保存先と別名のまま。
        // The first slot keeps the directory and alias used before multiple groups.
        GroupSlot first=GroupSlot.of(ROOT,0);
        assertEquals(new File(ROOT,"distributak"),first.directory);
        assertEquals("io.github.hidemas_suzuki_aka_ziek.distributak.wrap.v1",first.alias);
        assertEquals(0,first.index);
    }

    @Test public void secondSlotUsesItsOwnDirectoryAndAlias() {
        GroupSlot first=GroupSlot.of(ROOT,0),second=GroupSlot.of(ROOT,1);
        assertNotEquals(first.directory,second.directory);
        assertNotEquals(first.alias,second.alias);
        assertEquals(ROOT,second.directory.getParentFile());
        // 2 つ目のディレクトリは 1 つ目の中に置かない（1 つ目の消去で巻き込まない）。
        // The second directory is not inside the first one (erasing the first must not touch it).
        assertFalse(second.directory.getPath().startsWith(first.directory.getPath()+File.separator));
        assertEquals(1,GroupSlot.otherIndex(second.directory.getName()));
        assertEquals(-1,GroupSlot.otherIndex(first.directory.getName()));
        assertEquals(-1,GroupSlot.otherIndex("distributak-slot0"));
        assertEquals(-1,GroupSlot.otherIndex("distributak-slot01"));
    }

    @Test public void limitIsTwoGroupsAndOutOfRangeSlotsAreRefused() {
        assertEquals(2,GroupSlot.MAX_GROUPS);
        assertThrows(SecurityException.class,()->GroupSlot.of(ROOT,-1));
        assertThrows(SecurityException.class,()->GroupSlot.of(ROOT,GroupSlot.MAX_GROUPS));
    }

    @Test public void mismatchedDirectoryAndAliasAreRefused() {
        GroupSlot first=GroupSlot.of(ROOT,0),second=GroupSlot.of(ROOT,1);
        assertEquals(first.alias,GroupSlot.verify(ROOT,0,first.directory,first.alias).alias);
        assertEquals(second.alias,GroupSlot.verify(ROOT,1,second.directory,second.alias).alias);
        // 2 つ目の保存先に 1 つ目の別名、またはその逆の組は断る。
        // A pair of the second directory with the first alias, or the reverse, is refused.
        assertThrows(SecurityException.class,()->GroupSlot.verify(ROOT,1,second.directory,first.alias));
        assertThrows(SecurityException.class,()->GroupSlot.verify(ROOT,1,first.directory,second.alias));
        assertThrows(SecurityException.class,()->GroupSlot.verify(ROOT,0,second.directory,first.alias));
        assertThrows(SecurityException.class,()->GroupSlot.verify(ROOT,0,first.directory,second.alias));
        // 別の根から作った枠も断る。
        // A slot built from another root is refused too.
        GroupSlot foreign=GroupSlot.of(new File("/other"),1);
        assertThrows(SecurityException.class,()->GroupSlot.verify(ROOT,1,foreign.directory,foreign.alias));
    }
}
