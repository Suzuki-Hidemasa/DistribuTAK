// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;

/**
 * 端末全体のメモリと退避の上限を、動いているグループの数で均等に分ける（04 §8.4・9 章の 39 b）。
 * 分けるのは、一覧の予算（SyncLimits）・熱いキャッシュの量と件数・退避（ColdFileStore）の量と件数。グループが 1 つのときは今と同じ値になる。
 * 値は同期を始めるときに決まる。同期の途中で数が変わっても、次に同期を始めるまでは前の値のまま。
 * <p>
 * Splits the device-wide memory and spill limits evenly by the number of running groups (04 §8.4, chapter 9 item 39 b).
 * It splits the list budget (SyncLimits), the hot cache size and entry count, and the spill (ColdFileStore) size and file count. With one group the values are today's.
 * The values are fixed when sync starts. If the count changes during sync, the previous values stay until sync starts again.
 */
final class GroupBudget {
    // 熱いキャッシュの上限（今までの LanController の値）。
    // The hot cache caps (the values LanController used so far).
    private static final int CACHE_BYTES=4*1024*1024;
    private static final int CACHE_ENTRIES=8192;
    private GroupBudget(){}

    /**
     * 数を 1 から枠の上限までに収める。
     * <p>
     * Clamps the count from 1 to the slot limit.
     * @param groups 動いているグループの数。The number of running groups.
     * @return 分ける数。The divisor.
     */
    static int share(int groups){return Math.max(1,Math.min(GroupSlot.MAX_GROUPS,groups));}
    /**
     * 一覧の予算を分ける。
     * <p>
     * Splits the list budget.
     * @param base 端末全体の予算（SyncLimits.forHeap）。The device-wide budget (SyncLimits.forHeap).
     * @param groups 動いているグループの数。The number of running groups.
     * @return 1 つのグループの予算。One group's budget.
     */
    static SyncLimits limits(SyncLimits base,int groups){
        int n=share(groups);
        if(n==1){return base;}
        int peer=Math.max(1,base.peerBytes()/n);
        return new SyncLimits(peer,Math.max(peer,base.totalBytes()/n));
    }
    /**
     * 熱いキャッシュの量（予算の 4 分の 1、4 MiB まで。今までと同じ式）。
     * <p>
     * The hot cache size (a quarter of the budget, up to 4 MiB; the same formula as before).
     * @param limits そのグループの予算。The group's budget.
     * @return バイト数。The size in bytes.
     */
    static int cacheBytes(SyncLimits limits){return Math.max(1,Math.min(CACHE_BYTES,limits.totalBytes()/4));}
    /**
     * 熱いキャッシュの件数。
     * <p>
     * The hot cache entry count.
     * @param groups 動いているグループの数。The number of running groups.
     * @return 件数。The count.
     */
    static int cacheEntries(int groups){return Math.max(1,CACHE_ENTRIES/share(groups));}
    /**
     * 退避の量（端末全体で 64 MiB）。
     * <p>
     * The spill size (64 MiB for the whole device).
     * @param groups 動いているグループの数。The number of running groups.
     * @return バイト数。The size in bytes.
     */
    static long spillBytes(int groups){return Math.max(1,ColdFileStore.DEFAULT_BYTES/share(groups));}
    /**
     * 退避のファイルの数。
     * <p>
     * The spill file count.
     * @param groups 動いているグループの数。The number of running groups.
     * @return 件数。The count.
     */
    static int spillFiles(int groups){return Math.max(1,ColdFileStore.DEFAULT_FILES/share(groups));}
}
