// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * 端末で 1 つだけ作り、グループごとの LanController を受け持つ（04 §8.4）。
 * 起動では、1 つ目の制御（今のまま作ったもの）を預かり、作業スレッドで 1 回だけ立ち直り（recover）を走らせてから、目録にある 2 つ目からの枠を開く。
 * 2 つ目からの消去では、そのグループの通信を止めて手放したあと、同じ作業スレッドの最後の仕事として枠ごと外し、その制御を捨てる。1 つ目には触れない。
 * 目録が壊れているときや目録に無い枠があるときは、1 つ目はそのまま動かし、2 つ目は開かずに固定文で知らせる。消すのは利用者が 2 つ目の消去を押したときだけ（9 章の 38）。
 * 状態は作業スレッドだけで変え、読み出しは最後に決まった値を返す。Android に依らないので PC で試す。
 * <p>
 * Created once per device; it owns the per-group LanControllers (04 §8.4).
 * At start it holds the first controller (built as today), runs recovery once on the worker, then opens the second and later slots listed in the inventory.
 * Erasing a second or later group stops and releases that group's network, then removes the whole slot as the last task on the same worker and drops the controller. The first group is not touched.
 * When the inventory is broken or a slot is missing from it, the first group keeps running, the second is not opened and a fixed text is shown. Deletion happens only when the user presses erase for the second group (chapter 9 item 38).
 * State changes only on the worker; readers get the last settled values. It does not depend on Android, so it is tested on a PC.
 */
final class LanGroups implements AutoCloseable {
    static final String UNREADABLE="2 つ目のグループを読めません。消去して作り直してください";
    static final String REMOVED="2 つ目のグループを消去しました";
    static final String REMOVE_FAILED="2 つ目のグループを消去できません。もう一度消去を押してください";
    static final String ADD_REFUSED="2 つ目のグループを足せません";

    /**
     * 目録と枠の保存の口（製品は AndroidStateStore の static の口）。
     * <p>
     * The inventory and slot storage operations (the product uses AndroidStateStore's static methods).
     */
    interface Slots {
        /**
         * 起動のときの立ち直り。2 つ目からの保存を開く前に、作業スレッドで 1 回だけ呼ぶ。
         * <p>
         * Recovery at start. Called once on the worker before any second or later store opens.
         */
        void recover()throws Exception;
        /**
         * 目録にある枠の番号。
         * <p>
         * The slot numbers listed in the inventory.
         */
        Set<Integer> listed()throws Exception;
        /**
         * 番号から枠を作る（保存の根は口の側が持つ）。
         * <p>
         * Builds a slot from its number (the storage root is held by the implementation).
         */
        GroupSlot slot(int index);
        /**
         * 空いた枠を目録に書き、その保存を 1 回開いて作る。失敗したら枠を消して目録から外す。
         * <p>
         * Writes a free slot to the inventory and creates its store by opening it once. On failure the slot is deleted and dropped from the inventory.
         */
        GroupSlot add()throws Exception;
        /**
         * 2 つ目からの枠を外す（止めるのは呼ぶ側が済ませてある）。
         * <p>
         * Removes a second or later slot (the caller has already stopped it).
         */
        void remove(int index)throws Exception;
        /**
         * 目録を読まずに 2 つ目からの枠をすべて外し、目録を 1 つ目だけに書き直す（9 章の 38）。
         * <p>
         * Removes every second or later slot without reading the inventory and rewrites it to the first only (chapter 9 item 38).
         */
        void reset()throws Exception;
    }
    /**
     * 枠に結んだ制御を作る口。
     * <p>
     * Builds a controller bound to a slot.
     */
    interface Controllers { LanController open(GroupSlot slot)throws Exception; }

    private final Slots slots;
    private final Controllers controllers;
    private final LanRuntime.Tasks worker;
    private final Consumer<Runnable> main;
    private final Map<Integer,LanController> running=new TreeMap<>();
    // 作業スレッドだけで変える。読み出しのために volatile にする。
    // Changed only on the worker. Volatile for readers.
    private volatile Map<Integer,LanController> view;
    private volatile String notice;
    private volatile boolean broken;
    private boolean started,recovered,removing,closed;

    /**
     * 1 つ目の制御と口から作る。
     * <p>
     * Builds from the first controller and the operations.
     * @param first 今のまま作った 1 つ目の制御。The first controller built as today.
     * @param slots 目録と枠の保存の口。The inventory and slot storage operations.
     * @param controllers 枠に結んだ制御を作る口。Builds a controller bound to a slot.
     * @param worker 立ち直り・足す・外すを走らせる作業スレッド。The worker for recovery, adding and removing.
     * @param main 画面のスレッドへ、状態が変わったかもしれないことを知らせる口。いまは空の仕事を積むだけで、画面が読み直すのは段 4。Signals the screen thread that the state may have changed. For now it only queues an empty task; the screen rereading it is stage 4.
     */
    LanGroups(LanController first,Slots slots,Controllers controllers,LanRuntime.Tasks worker,Consumer<Runnable> main) {
        this.slots=Objects.requireNonNull(slots);this.controllers=Objects.requireNonNull(controllers);
        this.worker=Objects.requireNonNull(worker);this.main=Objects.requireNonNull(main);
        running.put(0,Objects.requireNonNull(first));
        view=Collections.unmodifiableMap(new TreeMap<>(running));
    }

    /**
     * 立ち直りと 2 つ目からの枠を開く仕事を、作業スレッドに 1 回だけ積む。
     * <p>
     * Queues recovery and opening of the second and later slots on the worker, once.
     */
    void start(){submit(this::startInternal);}
    private void startInternal() {
        if(started)return;
        started=true;
        try {
            slots.recover();
            Set<Integer> listed=slots.listed();
            recovered=true;
            for(int index:listed) {
                if(index==0)continue;
                open(slots.slot(index));
            }
        }catch(Exception|LinkageError e) {
            // 1 つ目は止めない。2 つ目は開かず、消すのは利用者の操作を待つ。
            // The first group is not stopped. The second is not opened, and deletion waits for the user.
            broken=true;notice=UNREADABLE;
        }
    }
    private void open(GroupSlot slot)throws Exception {
        LanController controller=controllers.open(slot);
        running.put(slot.index,controller);
    }

    /**
     * 2 つ目のグループの枠を足して、その制御を作る。立ち直りの前・壊れているとき・上限のときは断る。
     * <p>
     * Adds a slot for a second group and builds its controller. Refused before recovery, while broken, or at the limit.
     */
    void add(){submit(this::addInternal);}
    private void addInternal() {
        if(!recovered||broken||removing||running.size()>=GroupSlot.MAX_GROUPS){notice=ADD_REFUSED;return;}
        GroupSlot slot;
        try{slot=slots.add();}
        catch(Exception|LinkageError e){notice=ADD_REFUSED;return;}
        try{open(slot);notice=null;}
        catch(Exception|LinkageError e) {
            // 制御を作れなかった枠は、すぐに外す（残っても次の起動の立ち直りで外れる）。
            // A slot whose controller could not be built is removed now (if it stays, recovery at the next start removes it).
            try{slots.remove(slot.index);}catch(Exception|LinkageError ignored){/* 次の起動で外れる / Removed at the next start */}
            notice=ADD_REFUSED;
        }
    }

    /**
     * 2 つ目からのグループを消去する（枠ごと外す。9 章の 35・決定 a）。1 つ目は今の消去（LanController.erase）を使うので、ここでは何もしない。
     * 制御が動いていれば、その作業スレッドで止めて手放したあとで外す。壊れているときは、目録を読まずに外す（9 章の 38）。
     * <p>
     * Erases a second or later group (removing the whole slot; chapter 9 item 35, decision a). The first group uses the current erase (LanController.erase), so nothing happens here.
     * If its controller is running, the slot is removed on that controller's worker after it stops and releases. While broken, slots are removed without reading the inventory (chapter 9 item 38).
     * @param index 消す枠の番号。The slot number to erase.
     */
    void remove(int index){submit(()->removeInternal(index));}
    private void removeInternal(int index) {
        if(index<=0||index>=GroupSlot.MAX_GROUPS||removing)return;
        if(broken){finishRemoval(attempt(slots::reset),true);return;}
        LanController controller=running.remove(index);
        if(controller==null) {
            // 開けなかった枠（制御が無い）は、そのまま外す。
            // A slot that could not be opened (no controller) is removed directly.
            if(recovered)finishRemoval(attempt(()->slots.remove(index)),false);
            return;
        }
        removing=true;
        boolean closing=controller.closeThen(()->{
            boolean removed=attempt(()->slots.remove(index));
            submit(()->{removing=false;finishRemoval(removed,false);});
        });
        if(!closing){removing=false;finishRemoval(attempt(()->slots.remove(index)),false);}
    }
    private interface Step { void run()throws Exception; }
    private static boolean attempt(Step step) {
        try{step.run();return true;}catch(Exception|LinkageError e){return false;}
    }
    private void finishRemoval(boolean removed,boolean reset) {
        if(removed&&reset)broken=false;
        notice=removed?REMOVED:REMOVE_FAILED;
    }

    /**
     * 枠の制御。無ければ null。
     * <p>
     * The controller of a slot, or null.
     */
    LanController controller(int index){return view.get(index);}
    /**
     * 画面に出す固定文。無ければ null。
     * <p>
     * The fixed text for the screen, or null.
     */
    String notice(){return notice;}
    /**
     * 目録が読めず、2 つ目の消去だけを出す状態か。
     * <p>
     * Whether the inventory is unreadable and only erasing the second group is offered.
     */
    boolean broken(){return broken;}

    /**
     * すべてのグループの制御と作業スレッドを閉じる。
     * <p>
     * Closes every group's controller and the worker.
     */
    @Override public void close() {
        try{submit(()->{closed=true;for(LanController controller:running.values())controller.close();running.clear();});}
        finally{worker.close();}
    }

    private void submit(Runnable task) {
        try {
            worker.execute(()->{
                if(closed)return;
                try{task.run();}
                finally{view=Collections.unmodifiableMap(new TreeMap<>(running));main.accept(()->{});}
            });
        }catch(RejectedExecutionException ignored) {
            // 閉じたあとの操作は何もしない。
            // Operations after close do nothing.
        }
    }
}
