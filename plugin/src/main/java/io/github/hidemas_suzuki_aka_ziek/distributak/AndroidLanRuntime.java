// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.content.Context;
import android.os.*;
import android.util.Log;
import java.time.Clock;
import java.security.SecureRandom;
import java.util.concurrent.*;
import java.util.function.IntSupplier;
import com.atakmap.android.maps.MapView;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;

/** 公開Android APIを、制御へ渡す依存にまとめる。 */
final class AndroidLanRuntime {
    private AndroidLanRuntime(){}
    /**
     * 端末で 1 つの CoT のハブを作る（04 §8.4 段 3）。ATAK の口はこの中で 1 つだけ作る。
     * <p>
     * Builds the device-wide CoT hub (04 §8.4 stage 3). The single ATAK port is built here.
     */
    static CotHub hub(MapView map){
        return new CotHub(new AndroidCotPort(map,Clock.systemUTC(),AndroidClocks.MONOTONIC_NANOS));
    }
    /**
     * 1 本の作業スレッドを作る。制御ごとと LanGroups に 1 本ずつ使う。
     * <p>
     * Builds one worker thread. One is used per controller and one for LanGroups.
     * @param name スレッドの名前。The thread name.
     * @return 作業スレッドの口。The worker interface.
     */
    static LanRuntime.Tasks tasks(String name){
        var executor=Executors.newSingleThreadScheduledExecutor(r->new Thread(r,name));
        return new LanRuntime.Tasks(){
            public void execute(Runnable task){executor.execute(task);}
            public void repeat(Runnable task){executor.scheduleWithFixedDelay(task,1,1,TimeUnit.SECONDS);}
            public void repeatSync(Runnable task){executor.scheduleAtFixedRate(task,250,250,TimeUnit.MILLISECONDS);}
            public void close(){executor.shutdown();}
        };
    }
    /**
     * 1 つのグループの枠に結んだ制御を作る。保存はその枠だけを開く（04 §8.4）。
     * 1 つ目の枠は起動で作り、2 つ目の枠は LanGroups が作る（段 4）。
     * <p>
     * Builds a controller bound to one group slot. Only that slot's store is opened (04 §8.4).
     * The first slot is built at start; the second is built by LanGroups (stage 4).
     * @param cot ハブから受けた、その枠の口（CotHub.port）。The slot's port from the hub (CotHub.port).
     * @param share 動いているグループの数（メモリの上限を分ける数。9 章の 39 b）。The number of running groups (the divisor for memory limits; chapter 9 item 39 b).
     */
    static LanController create(Context context,LanController.Ui ui,Runnable loaderCheck,GroupSlot slot,CotPort cot,IntSupplier share){
        Context host=context.getApplicationContext();Handler main=new Handler(Looper.getMainLooper());
        var tasks=tasks("distributak-lan");
        // 保存の口はこの枠だけに結ぶ。
        // The store interface is bound to this slot only.
        var stores=new GroupStores(slot,opened->new AndroidStateStore(host,opened),(first,stop,wipe)->AndroidStateStore.erase(host,first,stop,wipe));
        // 端末全体の予算（ヒープの 8 分の 1）。グループの数で分けるのは同期を始めるとき（GroupBudget）。
        // The device-wide budget (one eighth of the heap). It is split by the number of groups when sync starts (GroupBudget).
        var random=new SecureRandom();
        return new LanController(ui,new LanRuntime(stores,changed->new WifiLan(host,changed),tasks,main::post,
                fixed->Log.i(LanController.TAG,fixed),loaderCheck,Clock.systemUTC(),AndroidClocks.MONOTONIC_NANOS,random,InvitationQr::encode,
                cot,SyncLimits.forHeap(Runtime.getRuntime().maxMemory()),random,share));
    }
}
