// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;

/**
 * 端末全体のメモリと退避のバイトの量を、動いているグループの数で均等に分ける（04 §8.4・9 章の 39 b）。
 * 分けるのは、一覧の予算の全体（SyncLimits.totalBytes）・熱いキャッシュの量（4 MiB）・退避（ColdFileStore）の 64 MiB の 3 つ。
 * 件数の上限（熱いキャッシュの参照・退避のファイルの数）は分けず、グループごとに今の値のまま。満杯のグループ 1 つで、参照と退避のファイルが 4096 件を超えて要ることがあるため（最悪の計測で 4350 件）。
 * 相手ごとの上限（SyncLimits.peerBytes。8 MiB）は 1 つのグループの中の相手 1 人の値なので分けない。ただし、分けた全体を超えないように抑える。
 * グループが 1 つのときは今と同じ値になる。値は同期を始めるときに決まる。同期の途中で数が変わっても、次に同期を始めるまでは前の値のまま。
 * <p>
 * Splits the device-wide memory and spill byte amounts evenly by the number of running groups (04 §8.4, chapter 9 item 39 b).
 * Three values are split: the list budget's total (SyncLimits.totalBytes), the hot cache size (4 MiB) and the 64 MiB of the spill (ColdFileStore).
 * The count limits (hot cache references and spill file count) are not split and stay at today's values per group, because one full group can need more than 4096 references and spill files (4350 in the worst measurement).
 * The per-peer limit (SyncLimits.peerBytes; 8 MiB) is the value for one peer inside one group, so it is not split. It is only capped so it never exceeds the split total.
 * With one group the values are today's. The values are fixed when sync starts. If the count changes during sync, the previous values stay until sync starts again.
 */
final class GroupBudget {
    // 熱いキャッシュの上限（今までの LanController の値）。量は分け、件数は分けない。
    // The hot cache caps (the values LanController used so far). The size is split; the count is not.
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
     * 一覧の予算を分ける。全体は数で割り、相手ごとの上限は割らずに、分けた全体までに抑える。
     * <p>
     * Splits the list budget. The total is divided by the count; the per-peer limit is not divided but capped at the split total.
     * @param base 端末全体の予算（SyncLimits.forHeap）。The device-wide budget (SyncLimits.forHeap).
     * @param groups 動いているグループの数。The number of running groups.
     * @return 1 つのグループの予算。One group's budget.
     */
    static SyncLimits limits(SyncLimits base,int groups){
        int n=share(groups);
        if(n==1){return base;}
        int total=Math.max(1,base.totalBytes()/n);
        return new SyncLimits(Math.min(base.peerBytes(),total),total);
    }
    /**
     * 熱いキャッシュの量。4 MiB を数で割った値と、そのグループの予算の 4 分の 1 の小さいほう（1 つのときは今までと同じ式）。
     * <p>
     * The hot cache size: the smaller of 4 MiB divided by the count and a quarter of the group's budget (the same formula as before for one group).
     * @param limits そのグループの予算。The group's budget.
     * @param groups 動いているグループの数。The number of running groups.
     * @return バイト数。The size in bytes.
     */
    static int cacheBytes(SyncLimits limits,int groups){return Math.max(1,Math.min(CACHE_BYTES/share(groups),limits.totalBytes()/4));}
    /**
     * 熱いキャッシュの件数（参照の数）。分けない。
     * <p>
     * The hot cache entry (reference) count. It is not split.
     * @param groups 動いているグループの数（使わない。分けないことを呼ぶ側で明らかにするため）。The number of running groups (unused; kept so callers show it is not split).
     * @return 件数。The count.
     */
    static int cacheEntries(int groups){return CACHE_ENTRIES;}
    /**
     * 退避の量（端末全体で 64 MiB）。
     * <p>
     * The spill size (64 MiB for the whole device).
     * @param groups 動いているグループの数。The number of running groups.
     * @return バイト数。The size in bytes.
     */
    static long spillBytes(int groups){return Math.max(1,ColdFileStore.DEFAULT_BYTES/share(groups));}
    /**
     * 退避のファイルの数。分けない。
     * <p>
     * The spill file count. It is not split.
     * @param groups 動いているグループの数（使わない。分けないことを呼ぶ側で明らかにするため）。The number of running groups (unused; kept so callers show it is not split).
     * @return 件数。The count.
     */
    static int spillFiles(int groups){return ColdFileStore.DEFAULT_FILES;}
}
