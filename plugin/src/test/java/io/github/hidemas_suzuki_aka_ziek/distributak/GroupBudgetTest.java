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
        assertEquals(4*1024*1024,GroupBudget.cacheBytes(base,1));
    }

    @Test public void twoGroupsShareOnlyTheByteAmounts(){
        // 必修 1・2: 2 つのグループでは、バイトの量（一覧の予算の全体・退避の 64 MiB・熱いキャッシュの 4 MiB）だけを半分ずつにする。
        // 件数（熱いキャッシュの参照・退避のファイルの数）は分けない。満杯のグループ 1 つで 4096 件を超えて要ることがあるため。
        // Required 1 and 2: with two groups only the byte amounts (the list budget's total, the 64 MiB spill, the 4 MiB hot cache) are halved.
        // The counts (hot cache references, spill file count) are not split, because one full group can need more than 4096.
        SyncLimits base=SyncLimits.forHeap(512L*1024*1024);
        SyncLimits half=GroupBudget.limits(base,2);
        assertEquals(base.totalBytes()/2,half.totalBytes());
        // 相手ごとの上限（8 MiB）は 1 つのグループの中の値なので分けない。
        // The per-peer limit (8 MiB) is a value inside one group, so it is not split.
        assertEquals(base.peerBytes(),half.peerBytes());
        assertEquals(ColdFileStore.DEFAULT_BYTES/2,GroupBudget.spillBytes(2));
        assertEquals(ColdFileStore.DEFAULT_FILES,GroupBudget.spillFiles(2));
        assertEquals(8192,GroupBudget.cacheEntries(2));
        // ヒープ 512 MiB でも、熱いキャッシュは 1 グループ 2 MiB（4 MiB を 2 で割る）。
        // Even with a 512 MiB heap, the hot cache is 2 MiB per group (4 MiB divided by 2).
        assertEquals(2*1024*1024,GroupBudget.cacheBytes(half,2));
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
        assertTrue(GroupBudget.cacheBytes(half,2)>=1);
    }
}
