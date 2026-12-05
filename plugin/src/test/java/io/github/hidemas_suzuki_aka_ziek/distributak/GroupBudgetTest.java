// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * メモリの上限を、動いているグループの数で均等に分ける試験（DTAK-13 段 4。04 §8.4・9 章の 39 b）。
 * <p>
 * Tests that the memory limits are split evenly by the number of running groups (DTAK-13 stage 4; 04 §8.4, chapter 9 item 39 b).
 */
public class GroupBudgetTest {
    @Test public void oneGroupKeepsTodaysLimits(){
        // グループが 1 つのときは、今と同じ値を使う。
        // With one group, today's values are used.
        SyncLimits base=SyncLimits.forHeap(512L*1024*1024);
        assertEquals(base,GroupBudget.limits(base,1));
        assertEquals(ColdFileStore.DEFAULT_BYTES,GroupBudget.spillBytes(1));
        assertEquals(ColdFileStore.DEFAULT_FILES,GroupBudget.spillFiles(1));
        assertEquals(8192,GroupBudget.cacheEntries(1));
        assertEquals(4*1024*1024,GroupBudget.cacheBytes(base));
    }

    @Test public void twoGroupsShareTheDeviceWideValuesEvenly(){
        // 2 つのグループでは、端末全体の値（一覧の予算・退避の 64 MiB と件数・熱いキャッシュ）を半分ずつにする。
        // With two groups, the device-wide values (list budget, the 64 MiB spill and its file count, the hot cache) are halved.
        SyncLimits base=SyncLimits.forHeap(512L*1024*1024);
        SyncLimits half=GroupBudget.limits(base,2);
        assertEquals(base.totalBytes()/2,half.totalBytes());
        assertEquals(base.peerBytes()/2,half.peerBytes());
        assertEquals(ColdFileStore.DEFAULT_BYTES/2,GroupBudget.spillBytes(2));
        assertEquals(ColdFileStore.DEFAULT_FILES/2,GroupBudget.spillFiles(2));
        assertEquals(4096,GroupBudget.cacheEntries(2));
        // 2 つの和は 1 つ分を超えない。
        // The sum of the two never exceeds one group's share.
        assertTrue(2L*half.totalBytes()<=base.totalBytes());
        assertTrue(2L*GroupBudget.spillBytes(2)<=ColdFileStore.DEFAULT_BYTES);
    }

    @Test public void shareIsClampedToTheSlotLimit(){
        // 数は 1 から枠の上限までに収める（0 や負の数でも 1 つ分）。
        // The count is clamped from 1 to the slot limit (0 or negative counts as one).
        SyncLimits base=SyncLimits.DEFAULT;
        assertEquals(base,GroupBudget.limits(base,0));
        assertEquals(GroupBudget.limits(base,GroupSlot.MAX_GROUPS),GroupBudget.limits(base,GroupSlot.MAX_GROUPS+5));
        assertEquals(1,GroupBudget.share(-1));
        assertEquals(GroupSlot.MAX_GROUPS,GroupBudget.share(99));
    }

    @Test public void smallHeapStillGivesAValidLimit(){
        // 小さいヒープでも、分けたあとの値が範囲内になる。
        // Even with a small heap, the split values stay in range.
        SyncLimits base=SyncLimits.forHeap(8);
        SyncLimits half=GroupBudget.limits(base,2);
        assertTrue(half.peerBytes()>=1);assertTrue(half.totalBytes()>=half.peerBytes());
        assertTrue(GroupBudget.cacheBytes(half)>=1);
    }
}
