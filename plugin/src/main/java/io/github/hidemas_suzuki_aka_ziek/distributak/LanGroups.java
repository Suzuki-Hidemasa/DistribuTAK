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
 * 2 つ目からの消去では、先にその制御を一覧から外して捨て、そのグループの通信を止めて手放したあと、その制御の作業スレッドの最後の仕事として枠ごと外す。1 つ目には触れない。
 * 目録が壊れているときや目録に無い枠があるとき（GroupInventory.Unreadable）だけ、1 つ目はそのまま動かし、2 つ目は開かずに UNREADABLE で知らせる。消すのは利用者が 2 つ目の消去を押したときだけ（9 章の 38）。
 * ほかの失敗（一時的な読み書き・制御を作る失敗など）は UNOPENABLE で起動し直しを頼み、2 つ目は消さない（2026-12-05 の利用者の決定 A）。
 * 状態は作業スレッドだけで変え、読み出しは最後に決まった値を返す。Android に依らないので PC で試す。
 * <p>
 * Created once per device; it owns the per-group LanControllers (04 §8.4).
 * At start it holds the first controller (built as today), runs recovery once on the worker, then opens the second and later slots listed in the inventory.
 * Erasing a second or later group first drops its controller from the list, stops and releases that group's network, then removes the whole slot as the last task on that controller's worker. The first group is not touched.
 * Only when the inventory is broken or a slot is missing from it (GroupInventory.Unreadable), the first group keeps running, the second is not opened and UNREADABLE is shown. Deletion happens only when the user presses erase for the second group (chapter 9 item 38).
 * Other failures (temporary I/O, failing to build the controller and so on) show UNOPENABLE asking for a restart, and the second group is not deleted (user decision A, 2026-12-05).
 * State changes only on the worker; readers get the last settled values. It does not depend on Android, so it is tested on a PC.
 */
final class LanGroups implements AutoCloseable {
    static final String UNREADABLE="2 つ目のグループを読めません。消去して作り直してください";
    static final String REMOVED="2 つ目のグループを消去しました";
    static final String REMOVE_FAILED="2 つ目のグループを消去できません。もう一度消去を押してください";
    static final String ADD_REFUSED="2 つ目のグループを足せません";
    static final String UNOPENABLE="2 つ目のグループを開けません。ATAK を起動し直してください";
    static final String REMOVE_REFUSED="2 つ目のグループを消去できません。この版では消せない保存があります";
    static final String ADD_RESTART="2 つ目のグループを足せません。ATAK を起動し直してください";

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
    // 動いているグループの数（開いている途中の枠を含む。メモリの上限を分ける数。9 章の 39 b）。
    // The number of running groups (including a slot being opened; the divisor for memory limits, chapter 9 item 39 b).
    private volatile int share=1;
    // 画面のための写し: 外し損ねた枠があるか・消去の途中か。
    // Copies for the screen: whether a slot failed to be removed, and whether an erase is in progress.
    private volatile boolean leftoverView,removingView;
    // 終わった「足す」の数（成否によらない）。adds は作業スレッドだけで変え、addsView は一覧の写しのあとで書く（画面が、足した結果と一覧を同じ順で読めるように）。
    // The number of finished adds (whatever the result). adds changes only on the worker; addsView is written after the list copy (so the screen reads the add result and the list in the same order).
    private int adds;
    private volatile int addsView;
    private boolean started,recovered,removing,closed;
    // 止め損ねて消去したあと。次の起動まで足すのを断る（古い通信が残っているかもしれないため）。
    // After an erase whose stop failed. Adding is refused until the next start (the old network may still be alive).
    private boolean stuck;
    // 起動で制御を作れなかった枠（消さない）と、消去のために止めて捨てたが外せなかった枠（消去を押し直せる）。
    // Slots whose controller could not be built at start (not deleted), and slots stopped and dropped for erasing that could not be removed (erase can be pressed again).
    private final Set<Integer> unopened=new java.util.TreeSet<>(),leftover=new java.util.TreeSet<>();

    /**
     * 1 つ目の制御と口から作る。
     * <p>
     * Builds from the first controller and the operations.
     * @param first 今のまま作った 1 つ目の制御。The first controller built as today.
     * @param slots 目録と枠の保存の口。The inventory and slot storage operations.
     * @param controllers 枠に結んだ制御を作る口。Builds a controller bound to a slot.
     * @param worker 立ち直り・足す・外すを走らせる作業スレッド。The worker for recovery, adding and removing.
     * @param main 画面のスレッドへ、状態が変わったかもしれないことを知らせる口。空の仕事を積む。製品は、その仕事のあとで画面が読み直す（GroupView.refresh）。Signals the screen thread that the state may have changed by queuing an empty task. In the product, the screen rereads after that task (GroupView.refresh).
     */
    LanGroups(LanController first,Slots slots,Controllers controllers,LanRuntime.Tasks worker,Consumer<Runnable> main) {
        this(first,slots,controllers,worker,main,1);
    }
    /**
     * 起動のときの、メモリの上限を分ける数を先に決めて作る（9 章の 39 b）。1 つ目の制御は立ち直りより先に同期を始めるので、目録にある枠の数を先に渡す。
     * 立ち直りが済んだら、動いているグループの数に直す。
     * <p>
     * Builds with the divisor for memory limits decided up front (chapter 9 item 39 b). The first controller starts sync before recovery, so the number of listed slots is passed first.
     * After recovery it becomes the number of running groups.
     * @param initialShare 起動のときの数（目録にある枠の数）。The count at start (the number of listed slots).
     */
    LanGroups(LanController first,Slots slots,Controllers controllers,LanRuntime.Tasks worker,Consumer<Runnable> main,int initialShare) {
        share=GroupBudget.share(initialShare);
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
        Set<Integer> listed;
        try {
            slots.recover();
            listed=slots.listed();
        }catch(GroupInventory.Unreadable e) {
            // 目録が壊れている・目録に無い枠があるときだけ、消去を出す（9 章の 38・決定 A）。1 つ目は止めない。消すのは利用者の操作を待つ。
            // Only a broken inventory or a slot missing from it offers erasing (chapter 9 item 38, decision A). The first group is not stopped; deletion waits for the user.
            broken=true;notice=UNREADABLE;return;
        }catch(Exception|LinkageError e) {
            // ほかの失敗（読み書き・鍵・リンクの枠など）は一時的とみなし、起動し直しを頼む。消去は勧めず、2 つ目は残す（決定 A）。
            // Other failures (I/O, keys, a linked slot and so on) are treated as temporary and ask for a restart. Erasing is not offered and the second group stays (decision A).
            notice=UNOPENABLE;return;
        }
        recovered=true;
        // 開く前に、目録にある枠の数をメモリの上限を分ける数にする（開いた制御が分けた値で同期を始めるように）。
        // Before opening, the number of listed slots becomes the divisor for memory limits (so the opened controllers start sync with the split values).
        int expected=1;
        for(int index:listed)if(index!=0)expected++;
        share=expected;
        for(int index:listed) {
            if(index==0)continue;
            try{open(slots.slot(index));}
            catch(Exception|LinkageError e) {
                // 制御を作る失敗は、例外の型によらず一時的とみなす（決定 A）。枠は目録に残し、足すのも消すのも断る。
                // A failure to build the controller is treated as temporary whatever the exception type (decision A). The slot stays listed; adding and erasing are refused.
                unopened.add(index);notice=UNOPENABLE;
            }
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
        try{addOnce();}finally{adds++;}
    }
    private void addOnce() {
        // 読めない・開けないの固定文は、断っても上書きしない（そちらのほうが直し方を伝える）。
        // The unreadable and unopenable texts are not overwritten when refusing (they tell how to recover).
        if(broken||UNOPENABLE.equals(notice))return;
        if(stuck){notice=ADD_RESTART;return;}
        if(!recovered||removing||running.size()+unopened.size()+leftover.size()>=GroupSlot.MAX_GROUPS){notice=ADD_REFUSED;return;}
        GroupSlot slot;
        try{slot=slots.add();}
        catch(Exception|LinkageError e){notice=ADD_REFUSED;return;}
        // 開いている途中の枠も数に入れる。
        // The slot being opened counts too.
        share=running.size()+1;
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
     * 制御が動いていれば、その作業スレッドで止めて手放したあとで外す。止め損ねても外すが、次の起動まで足すのを断る（ADD_RESTART）。
     * 外すのに失敗したときは、制御は止めて捨てたまま枠が残り、もう一度押せば外し直す。壊れているときは、目録を読まずに外す（9 章の 38）。
     * 起動で開けなかった枠（UNOPENABLE）は消さない。
     * <p>
     * Erases a second or later group (removing the whole slot; chapter 9 item 35, decision a). The first group uses the current erase (LanController.erase), so nothing happens here.
     * If its controller is running, the slot is removed on that controller's worker after it stops and releases. Even if stopping fails the slot is removed, but adding is refused until the next start (ADD_RESTART).
     * If removing fails, the controller stays stopped and dropped while the slot remains; pressing again removes it. While broken, slots are removed without reading the inventory (chapter 9 item 38).
     * A slot that failed to open at start (UNOPENABLE) is not deleted.
     * @param index 消す枠の番号。The slot number to erase.
     */
    void remove(int index){submit(()->removeInternal(index));}
    private void removeInternal(int index) {
        if(index<=0||index>=GroupSlot.MAX_GROUPS||removing)return;
        if(broken) {
            String result=attempt(slots::reset);
            if(REMOVED.equals(result)) {
                // 目録は 1 つ目だけに書き直したので、次の起動を待たずに足せる（必修 1）。
                // The inventory now lists only the first slot, so adding works without waiting for the next start (required 1).
                broken=false;recovered=true;leftover.clear();
            }
            notice=result;return;
        }
        LanController controller=running.remove(index);
        if(controller==null) {
            // 消去のために止めて捨てたが外せなかった枠だけ、そのまま外し直す。起動で開けなかった枠は消さない（決定 A）。
            // Only a slot that was stopped and dropped for erasing but could not be removed is removed again directly. A slot that failed to open at start is not deleted (decision A).
            if(leftover.contains(index))finishRemoval(index,attempt(()->slots.remove(index)));
            return;
        }
        // 先に一覧から外して画面から外し（制御を捨てる）、そのグループを止めて手放したあと、その作業スレッドの最後の仕事として枠を外す。
        // First drop it from the list and the screen (discarding the controller), then stop and release that group, then remove the slot as the last task on its worker.
        removing=true;
        boolean closing;
        try {
            closing=controller.closeThen(clean->{
                String result=REMOVE_FAILED;
                try{result=attempt(()->slots.remove(index));}
                finally {
                    String settled=result;
                    // removing と stuck は LanGroups の作業スレッドでだけ変える。after の中で Error が出ても戻す。
                    // removing and stuck change only on the LanGroups worker. They are reset even if an Error occurs inside after.
                    submit(()->{removing=false;if(!clean)stuck=true;finishRemoval(index,settled);});
                }
            });
        }catch(RuntimeException e) {
            removing=false;leftover.add(index);notice=REMOVE_FAILED;return;
        }
        if(!closing){removing=false;finishRemoval(index,attempt(()->slots.remove(index)));}
    }
    private interface Step { void run()throws Exception; }
    private static String attempt(Step step) {
        try{step.run();return REMOVED;}
        catch(GroupInventory.Refused e){return REMOVE_REFUSED;}
        catch(Exception|LinkageError e){return REMOVE_FAILED;}
    }
    private void finishRemoval(int index,String result) {
        if(REMOVED.equals(result))leftover.remove(index);else leftover.add(index);
        notice=result;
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
     * 動いているグループの数（開いている途中の枠を含む）。メモリの上限を分けるのに使う（9 章の 39 b）。
     * <p>
     * The number of running groups (including a slot being opened). Used to split the memory limits (chapter 9 item 39 b).
     */
    int share(){return share;}
    /**
     * 消去のために止めて捨てたが、外せなかった枠があるか（消去を押し直せる）。
     * <p>
     * Whether a slot was stopped and dropped for erasing but could not be removed (erase can be pressed again).
     */
    boolean leftover(){return leftoverView;}
    /**
     * 2 つ目の消去の途中か。
     * <p>
     * Whether erasing the second group is in progress.
     */
    boolean removing(){return removingView;}
    /**
     * 終わった「足す」の数（成否によらない）。画面が、押した「足す」の結果が出たかを知るのに使う。
     * <p>
     * The number of finished adds (whatever the result). The screen uses it to know whether the add it pressed has settled.
     */
    int addsDone(){return addsView;}

    /**
     * ATAK を閉じるときに、1 つ目の制御を先に直接閉じてから LanGroups を閉じる（04 §8.4）。
     * LanGroups の作業スレッドに仕事が残っていても、1 つ目はすぐに止まる。LanGroups が閉じるときの 2 回目の close は何もしない。
     * LanGroups を作る途中で失敗したとき（groups が null）も、1 つ目は閉じる。
     * <p>
     * When ATAK closes, closes the first controller directly first, then closes LanGroups (04 §8.4).
     * The first group stops right away even if work remains on the LanGroups worker. The second close from LanGroups does nothing.
     * The first group is closed even when building LanGroups failed (groups is null).
     * @param first 1 つ目の制御。無ければ null。The first controller, or null.
     * @param groups 端末の LanGroups。無ければ null。The device's LanGroups, or null.
     */
    static void closeAll(LanController first,LanGroups groups){
        try{if(first!=null)first.close();}
        finally{if(groups!=null)groups.close();}
    }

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
                finally{
                    view=Collections.unmodifiableMap(new TreeMap<>(running));
                    share=Math.max(1,running.size());leftoverView=!leftover.isEmpty();removingView=removing;addsView=adds;
                    main.accept(()->{});
                }
            });
        }catch(RejectedExecutionException ignored) {
            // 閉じたあとの操作は何もしない。
            // Operations after close do nothing.
        }
    }
}
