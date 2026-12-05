// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.content.Context;
import android.os.*;
import android.util.Log;
import java.time.Clock;
import java.security.SecureRandom;
import java.util.concurrent.*;
import com.atakmap.android.maps.MapView;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncLimits;

/** 公開Android APIを、制御へ渡す依存にまとめる。 */
final class AndroidLanRuntime {
    private AndroidLanRuntime(){}
    static LanController create(Context context,LanController.Ui ui,Runnable loaderCheck,MapView map){
        return create(context,ui,loaderCheck,map,GroupSlot.of(context.getApplicationContext().getNoBackupFilesDir(),0));
    }
    /**
     * 1 つのグループの枠に結んだ制御を作る。保存はその枠だけを開く（04 §8.4）。
     * 製品ではまだ 1 つ目の枠だけで呼ぶ（2 つ目の画面と LanGroups の組み込みは段 4）。
     * <p>
     * Builds a controller bound to one group slot. Only that slot's store is opened (04 §8.4).
     * The product still calls it only with the first slot (the second group's screen and wiring LanGroups in are stage 4).
     */
    static LanController create(Context context,LanController.Ui ui,Runnable loaderCheck,MapView map,GroupSlot slot){
        Context host=context.getApplicationContext();Handler main=new Handler(Looper.getMainLooper());
        var executor=Executors.newSingleThreadScheduledExecutor(r->new Thread(r,"distributak-lan"));
        var tasks=new LanRuntime.Tasks(){
            public void execute(Runnable task){executor.execute(task);}
            public void repeat(Runnable task){executor.scheduleWithFixedDelay(task,1,1,TimeUnit.SECONDS);}
            public void repeatSync(Runnable task){executor.scheduleAtFixedRate(task,250,250,TimeUnit.MILLISECONDS);}
            public void close(){executor.shutdown();}
        };
        // 保存の口はこの枠だけに結ぶ。
        // The store interface is bound to this slot only.
        var stores=new GroupStores(slot,opened->new AndroidStateStore(host,opened),(first,stop,wipe)->AndroidStateStore.erase(host,first,stop,wipe));
        return new LanController(ui,new LanRuntime(stores,changed->new WifiLan(host,changed),tasks,main::post,
                fixed->Log.i(LanController.TAG,fixed),loaderCheck,Clock.systemUTC(),AndroidClocks.MONOTONIC_NANOS,new SecureRandom(),InvitationQr::encode,
                new AndroidCotPort(map,Clock.systemUTC(),AndroidClocks.MONOTONIC_NANOS),SyncLimits.forHeap(Runtime.getRuntime().maxMemory())));
    }
}
