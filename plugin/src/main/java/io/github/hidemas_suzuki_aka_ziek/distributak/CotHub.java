// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.CotRecord;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncState;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

/**
 * 端末で 1 つの CoT の配り口（ハブ。04 §8.4 段 3）。ATAK の口（CotPort）と柵は聞き手を 1 つしか持てないので、本物の口を 1 つだけ預かり、グループごとの口（port）へ配る。
 * 自分の位置は、動いているグループのうち、位置を送ると選んだグループ（既定は送る。AC#5）へ渡す。どれかのグループから受けた uid は、どのグループへも位置として渡さない（AC#1。確かめはこの 1 か所にまとめる）。
 * 柵は全グループで 1 つにし、動いているグループが受けた uid の集合の和を渡す。グループが止まる（消去を含む）と、その分だけを和から外す（9 章の 36）。
 * 本物の口は、最初のグループが始めたときに始め、最後のグループが止まったときに止める。グループが 1 つだけのときは、今までと同じ呼び出しになる。
 * Android に依らないので PC で試す。
 * <p>
 * The device-wide CoT hub (04 §8.4 stage 3). The ATAK port (CotPort) and the fence can hold only one listener, so the hub holds the single real port and hands out a port per group.
 * The own position is passed to the running groups that chose to send it (sending by default; AC#5). A uid received from any group is never passed to any group as a position (AC#1; the check lives in this one place).
 * The fence is shared by all groups and gets the union of the uids received by the running groups. When a group stops (including erasing), only its share leaves the union (chapter 9 item 36).
 * The real port starts when the first group starts and stops when the last group stops. With a single group the calls are the same as before.
 * It does not depend on Android, so it is tested on a PC.
 */
final class CotHub {
    private final CotPort real;
    private final Object lock=new Object();
    // 始めてから止めるまでのグループの口。lock の中でだけ変える。
    // The group ports between start and stop. Changed only inside lock.
    private final List<Port> started=new ArrayList<>();
    // 柵へ渡した和。lock の中でだけ変える。
    // The union passed to the fence. Changed only inside lock.
    private Set<String> union=Set.of();
    // 位置を送らない枠（AC#5。枠ごとに選ぶ。既定は送る）。lock の中でだけ読み書きする。口を作り直しても残る。
    // Slots that do not send the position (AC#5; chosen per slot, sending by default). Read and written only inside lock. It survives rebuilding the port.
    private final boolean[] positionOff=new boolean[GroupSlot.MAX_GROUPS];
    private final CotPort.Listener fanOut=new FanOut();

    /**
     * 本物の口を 1 つ預かって作る。
     * <p>
     * Builds the hub around the single real port.
     * @param real ATAK の本物の口。The real ATAK port.
     */
    CotHub(CotPort real){this.real=Objects.requireNonNull(real);}

    /**
     * グループの枠に結んだ口を新しく作る。枠を外して足し直したときは、新しい口を使う。
     * <p>
     * Builds a new port bound to a group slot. When a slot is removed and added again, a new port is used.
     * @param index 枠の番号。The slot number.
     * @return そのグループの口。The group's port.
     */
    CotPort port(int index){
        if(index<0||index>=GroupSlot.MAX_GROUPS)throw new IllegalArgumentException("グループの枠の番号が違います");
        return new Port(index);
    }

    /**
     * その枠のグループへ、自分の位置を送るかを選ぶ（AC#5。今は位置だけ）。送らない枠には、ATAK からの自分の位置を渡さない。
     * ハブが持つのはメモリの中の値だけ。保存は枠の position.bin（PositionChoice）で、そのグループの制御が保存を開くとき・消去したとき・選び直したときに、口（CotPort.sendPosition）からここへ渡す。
     * <p>
     * Chooses whether the own position is sent to the group of a slot (AC#5; only the position for now). A slot that opted out gets no own position from ATAK.
     * The hub keeps only the in-memory value. It is saved in the slot's position.bin (PositionChoice); the group's controller passes it here through its port (CotPort.sendPosition) when it opens the store, erases, or chooses again.
     * @param index 枠の番号。The slot number.
     * @param send 送るなら true。True to send.
     */
    void sendPosition(int index,boolean send){
        if(index<0||index>=GroupSlot.MAX_GROUPS)throw new IllegalArgumentException("グループの枠の番号が違います");
        synchronized(lock){positionOff[index]=!send;}
    }
    /**
     * その枠のグループへ、自分の位置を送るか。
     * <p>
     * Whether the own position is sent to the group of a slot.
     * @param index 枠の番号。The slot number.
     * @return 送るなら true。True when it is sent.
     */
    boolean sendsPosition(int index){
        if(index<0||index>=GroupSlot.MAX_GROUPS)throw new IllegalArgumentException("グループの枠の番号が違います");
        synchronized(lock){return !positionOff[index];}
    }

    /**
     * 1 つのグループの聞き手と見張りの組。止めたあとに null を読まないよう、lock の中で写して使う。position は、そのとき位置を送るか。
     * <p>
     * One group's listener and guard. Copied inside lock so a stopped port is never read as null. position tells whether the position is sent at that moment.
     */
    private record Binding(CotPort.Listener listener,Consumer<Runnable> guarded,boolean position){}
    private List<Binding> running(){
        synchronized(lock){
            List<Binding> list=new ArrayList<>();
            for(Port port:started)list.add(new Binding(port.listener,port.guarded,!positionOff[port.index]));
            return list;
        }
    }
    private boolean received(String uid){synchronized(lock){return uid!=null&&union.contains(uid);}}
    // lock の中で呼ぶ。動いているグループの集合の和を作り直して柵へ渡す。柵が受け取ってから和を書き換える（投げたらハブの和は前のまま）。
    // Called inside lock. Rebuilds the union of the running groups' sets and passes it to the fence. The union changes only after the fence accepts it (if it throws, the hub keeps the previous union).
    private void pushUnion(){
        Set<String> next=new HashSet<>();for(Port port:started)next.addAll(port.received);
        Set<String> copy=Set.copyOf(next);real.saved(copy);union=copy;
    }

    /**
     * 本物の口からの知らせを、動いているグループへ配る。各グループへの呼び出しは、そのグループの見張り（guardedMain）の中で行い、失敗はそのグループだけを止める。
     * <p>
     * Fans out notices from the real port to the running groups. Each group is called inside its own guard (guardedMain), so a failure stops only that group.
     */
    private final class FanOut implements CotPort.Listener {
        @Override public void captureStarted(){
            for(Binding port:running())port.guarded.accept(port.listener::captureStarted);
        }
        @Override public void position(String uid,byte[] xml){
            // 自分の位置だけを配る。どれかのグループから受けた uid は、印にかかわらず渡さない（AC#1・AC#7）。
            // Only the own position is fanned out. A uid received from any group is never passed, whatever its mark (AC#1, AC#7).
            if(uid==null||!uid.equals(real.selfUid())||received(uid))return;
            // 位置を送らないと選んだグループには渡さない（AC#5）。
            // Groups that opted out of sending the position get nothing (AC#5).
            for(Binding port:running())if(port.position)port.guarded.accept(()->port.listener.position(uid,xml));
        }
        @Override public void external(String uid){
            // どのグループからも受けていない uid は、すべてのグループへ外来として知らせる。どれかのグループから受けた uid は、外来の印を持つグループにだけ知らせる。
            // A uid received from no group is reported as external to every group. A uid received from some group is reported only to the groups that marked it as external.
            boolean fenced=received(uid);
            for(Binding port:running())port.guarded.accept(()->{if(!fenced||port.listener.externalMarked(uid))port.listener.external(uid);});
        }
        @Override public boolean externalMarked(String uid){
            // 各グループへの問い合わせもそのグループの見張りの中で行う。失敗したグループは印なしとみなし、そのグループだけを止める。
            // Each group is asked inside its own guard too. A failing group counts as unmarked and only that group stops.
            boolean[] marked={false};
            for(Binding port:running()){
                if(marked[0])break;
                port.guarded.accept(()->{if(port.listener.externalMarked(uid))marked[0]=true;});
            }
            return marked[0];
        }
    }

    /**
     * 本物の口の main の仕事の見張り。本物の口そのものの失敗は、動いているすべてのグループの見張りへ渡して止める。
     * <p>
     * Guards the real port's main tasks. A failure of the real port itself is passed to every running group's guard to stop them.
     */
    private void guard(Runnable action){
        try{action.run();}
        catch(RuntimeException failure){
            // どのグループも動いていなければ、今までの runMain と同じく ATAK のスレッドへは投げずに捨てる。
            // If no group is running, drop it without throwing into ATAK's thread, as runMain did before.
            for(Binding port:running())port.guarded.accept(()->{throw failure;});
        }
    }

    /**
     * 1 つのグループの口。LanController からは、今までの CotPort と同じに見える。
     * <p>
     * One group's port. To LanController it looks the same as the previous CotPort.
     */
    private final class Port implements CotPort {
        private final int index;
        // lock の中でだけ変える。
        // Changed only inside lock.
        private Set<String> received=Set.of();
        private Listener listener;
        private Consumer<Runnable> guarded;
        private boolean active;
        Port(int index){this.index=index;}

        @Override public String selfUid(){return real.selfUid();}
        @Override public void start(Listener listener,Consumer<Runnable> guardedMain){
            Objects.requireNonNull(listener);Objects.requireNonNull(guardedMain);
            boolean first;
            synchronized(lock){
                if(active)throw new IllegalStateException("同期の口は使用中です");
                // 同じ枠の別の口（枠を外して足し直す前の古い口など）が動いていれば断る。同じグループが 2 つ動かないようにする。
                // Refuse if another port for the same slot (such as an old port from before the slot was removed and added again) is running, so one group never runs twice.
                for(Port port:started)if(port.index==index)throw new IllegalStateException("同期の口は使用中です");
                this.listener=listener;guarded=guardedMain;active=true;
                first=started.isEmpty();started.add(this);
                try{
                    pushUnion();
                    if(first)real.start(fanOut,CotHub.this::guard);
                }catch(RuntimeException|Error failure){
                    started.remove(this);active=false;this.listener=null;guarded=null;
                    // 本物の口は使用中にしたあとで投げることがある。最初のグループなら、ここで止める（失敗したグループの stop が main に届く前に、もう片方が始められるように）。
                    // The real port may throw after becoming active. For the first group, stop it here (so the other group can start before the failed group's stop reaches main).
                    try{
                        if(started.isEmpty()){union=Set.of();real.stop();}
                        else pushUnion();
                    }catch(RuntimeException ignored){/* 元の失敗を返す / Report the original failure */}
                    throw failure;
                }
            }
            // 本物の口が動いていたら、始めたことをこのグループにだけ知らせる（最初のグループは本物の口が知らせる）。
            // If the real port was already running, tell only this group that capture started (for the first group the real port tells it).
            if(!first)listener.captureStarted();
        }
        @Override public void saved(Set<String> uids){
            // 上限はグループごと（今までと同じ）。柵は全グループの和を持つ。
            // The limit is per group (as before). The fence holds the union of all groups.
            if(uids.size()>SyncState.MAX_UIDS)throw new IllegalArgumentException("柵の記録が上限です");
            Set<String> copy=Set.copyOf(uids);
            synchronized(lock){
                Set<String> previous=received;received=copy;
                // 止めたあとの遅れた保存は柵へ渡さない。次に始めるときに和へ入る（9 章の 36）。柵が断ったら、このグループの集合も前に戻す（ハブと柵を食い違わせない）。
                // A late save after stopping does not reach the fence. It joins the union at the next start (chapter 9 item 36). If the fence refuses, this group's set goes back too (the hub and the fence never disagree).
                if(active)try{pushUnion();}catch(RuntimeException|Error failure){received=previous;throw failure;}
            }
        }
        @Override public void captureSaved(SyncState state){
            // 作った物の捕まえ方は、まだ 1 つ目のグループの分だけ（作った物を送るグループの選択は DTAK-15 のあと）。
            // Created-object capture still uses only the first group's state (choosing groups for created objects comes after DTAK-15).
            if(index==0)real.captureSaved(state);
        }
        @Override public void reconnected(){if(isActive())real.reconnected();}
        @Override public void accept(CotRecord record){
            // そのグループが受けた uid だけを ATAK へ渡す。本物の口は柵の和と登録の状態でもう一度確かめる。
            // Only uids this group received go to ATAK. The real port checks again against the fence union and registration.
            boolean own;synchronized(lock){own=active&&received.contains(record.uid());}
            if(own)real.accept(record);
        }
        @Override public void debug(){real.debug();}
        @Override public void debugFenceOnly(){real.debugFenceOnly();}
        @Override public void debugSend(Send method){real.debugSend(method);}
        @Override public boolean ready(){return isActive()&&real.ready();}
        @Override public boolean failed(){return isActive()&&real.failed();}
        @Override public void poll(long nanos){real.poll(nanos);}
        @Override public long importAttempts(){return real.importAttempts();}
        @Override public String diagnostics(){return real.diagnostics();}
        @Override public String captureStatus(){return real.captureStatus();}
        @Override public void sendPosition(boolean send){CotHub.this.sendPosition(index,send);}
        @Override public void stop(){
            synchronized(lock){
                boolean was=active;
                active=false;started.remove(this);received=Set.of();listener=null;guarded=null;
                // 最後のグループなら本物の口を止める（今までと同じく、始めていなくても呼ぶ）。ほかが動いていれば、この分だけを柵から外す。
                // If this is the last group, stop the real port (called even if not started, as before). Otherwise drop only this share from the fence.
                if(started.isEmpty()){union=Set.of();real.stop();}
                else if(was)pushUnion();
            }
        }
        private boolean isActive(){synchronized(lock){return active;}}
    }
}
