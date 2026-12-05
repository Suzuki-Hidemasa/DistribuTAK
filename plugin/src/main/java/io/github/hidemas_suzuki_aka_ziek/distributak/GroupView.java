// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 2 つのグループの画面の切り替え（DTAK-13 段 4。04 §8.4）。1 つ目と 2 つ目に画面を 1 つずつ持ち、選んだ方だけを見せる。
 * 2 つ目の画面は、2 つ目のグループがあるあいだだけ、その制御に結ぶ。2 つ目の制御には、画面の代わりに Proxy を渡す。
 * Proxy は作業スレッドで作れ、画面に結ぶまでの表示を覚え、外したあとは何も画面へ渡さない（QR の画素は消す）。
 * 何を押せるか（足す・消す・選ぶ）は LanGroups の値だけから決める。Android に依らないので PC で試す。refresh・select・shown は画面のスレッドで呼ぶ。
 * <p>
 * Switches the screens of two groups (DTAK-13 stage 4; 04 §8.4). It holds one screen for the first and one for the second, and shows only the selected one.
 * The second screen is attached to the second group's controller only while that group exists. The second controller gets a Proxy instead of the screen.
 * A Proxy can be built on the worker; it remembers the render from before it is attached, and after it is detached it passes nothing to the screen (QR pixels are wiped).
 * What can be pressed (add, erase, select) is decided only from LanGroups' values. It does not depend on Android, so it is tested on a PC. Call refresh, select and shown on the screen thread.
 */
final class GroupView {
    /**
     * 1 つのグループの画面（製品は LanScreen）。
     * <p>
     * One group's screen (LanScreen in the product).
     */
    interface Screen extends LanController.Ui {
        /**
         * 制御に結ぶ。
         * <p>
         * Attaches to a controller.
         * @param controller その制御。The controller.
         */
        void attach(LanController controller);
        /**
         * 制御から外し、秘密の窓を閉じ、押せないようにする。
         * <p>
         * Detaches from the controller, closes secure windows and disables the buttons.
         */
        void detach();
        /**
         * 見せるか隠すか。隠すと秘密の窓を閉じる。
         * <p>
         * Shows or hides it. Hiding closes secure windows.
         * @param visible 見せるなら true。True to show.
         */
        void setVisible(boolean visible);
    }

    /**
     * 画面に出す選択肢。
     * <p>
     * The choices shown on the screen.
     */
    static final class Choices {
        /** 2 つ目のグループがあるか。Whether the second group exists. */
        final boolean second;
        /** 2 つ目を足すを押せるか。Whether "add the second group" can be pressed. */
        final boolean add;
        /** 2 つ目の消去を押せるか。Whether "erase the second group" can be pressed. */
        final boolean remove;
        /** 選んでいる枠の番号。The selected slot number. */
        final int selected;
        /** LanGroups の固定文。無ければ null。LanGroups' fixed text, or null. */
        final String notice;
        Choices(boolean second,boolean add,boolean remove,int selected,String notice){
            this.second=second;this.add=add;this.remove=remove;this.selected=selected;this.notice=notice;
        }
    }

    // 足すのを断る固定文（起動し直しを頼むもの）。
    // Fixed texts that refuse adding (asking for a restart).
    private static final List<String> NO_ADD=List.of(LanGroups.UNOPENABLE,LanGroups.ADD_RESTART);
    private final Screen first,second;
    // 作業スレッドで作った Proxy を、制御ごとに預かる。画面のスレッドで取り出す。
    // Proxies built on the worker, kept per controller. Taken out on the screen thread.
    private final Map<LanController,Proxy> proxies=new ConcurrentHashMap<>();
    private LanController attached;
    private Proxy attachedProxy;
    private int selected;
    private boolean shown,selectAdded;
    // 押した「足す」が終わったとみなす LanGroups.addsDone の値。0 なら待っていない。
    // The LanGroups.addsDone value at which the pressed add counts as settled. 0 means not waiting.
    private int pendingAdd;
    private Choices choices=new Choices(false,false,false,0,null);

    /**
     * 1 つ目と 2 つ目の画面から作る。
     * <p>
     * Builds from the first and second screens.
     * @param first 1 つ目の画面。The first screen.
     * @param second 2 つ目の画面。The second screen.
     */
    GroupView(Screen first,Screen second){this.first=Objects.requireNonNull(first);this.second=Objects.requireNonNull(second);}

    /**
     * 2 つ目の制御に渡す Proxy を作る（作業スレッドで呼べる）。
     * <p>
     * Builds a Proxy for the second controller (callable on the worker).
     * @return 新しい Proxy。A new Proxy.
     */
    Proxy proxy(){return new Proxy();}
    /**
     * 作った制御とその Proxy を結び付けて預ける（作業スレッドで呼べる）。画面に結ぶのは次の refresh。
     * <p>
     * Records a built controller with its Proxy (callable on the worker). It is attached to the screen at the next refresh.
     * @param controller 作った制御。The built controller.
     * @param proxy その制御に渡した Proxy。The Proxy passed to that controller.
     */
    void bind(LanController controller,Proxy proxy){proxies.put(Objects.requireNonNull(controller),Objects.requireNonNull(proxy));}

    /**
     * 利用者が 2 つ目を足すを押した。その「足す」の結果が出るまで、足すを押せなくする（2 回押しで「足せません」が残らないように）。
     * 2 つ目ができたら、その画面へ切り替える。足せなかったときは、切り替えの印を下ろす。
     * <p>
     * The user pressed "add the second group". Adding cannot be pressed again until that add settles (so a double press never leaves "cannot add").
     * When the second group appears, the view switches to it. If adding fails, the switch flag is cleared.
     * @param groups 端末の LanGroups。The device's LanGroups.
     */
    void adding(LanGroups groups){selectAdded=true;pendingAdd=groups.addsDone()+1;}

    /**
     * LanGroups の今の値から、画面を結び直し、選択肢を作り直す。
     * <p>
     * Reattaches the screens and rebuilds the choices from LanGroups' current values.
     * @param groups 端末の LanGroups。The device's LanGroups.
     */
    void refresh(LanGroups groups){
        // 先に「足す」の終わりを読んでから一覧を読む（LanGroups は一覧の写しのあとで数を書くので、終わったなら一覧も新しい）。
        // Read whether the add finished before reading the list (LanGroups writes the count after the list copy, so a finished add means the list is new too).
        boolean addSettled=pendingAdd!=0&&groups.addsDone()>=pendingAdd;
        LanController current=groups.controller(1);
        if(current!=attached){
            // 前の 2 つ目を外す。古い制御からの表示は、もう画面へ届かない。
            // Detach the previous second group. Renders from the old controller no longer reach the screen.
            if(attachedProxy!=null)attachedProxy.detach();
            if(attached!=null)second.detach();
            attached=current;attachedProxy=null;
            if(current!=null){
                attachedProxy=proxies.remove(current);
                second.attach(current);
                if(attachedProxy!=null)attachedProxy.attach(second);
                if(selectAdded){selected=1;selectAdded=false;}
            }
        }
        // 押した「足す」が終わったら（足せなかったときも）、切り替えの印を下ろして、足すを押せるように戻す。
        // Once the pressed add has settled (even if it failed), clear the switch flag and allow adding again.
        if(addSettled){pendingAdd=0;selectAdded=false;}
        if(attached==null&&selected==1)selected=0;
        boolean has=attached!=null,broken=groups.broken(),leftover=groups.leftover(),removing=groups.removing();
        String notice=groups.notice();
        boolean add=pendingAdd==0&&!has&&!broken&&!leftover&&!removing&&(notice==null||!NO_ADD.contains(notice));
        boolean remove=!removing&&(has||broken||leftover);
        choices=new Choices(has,add,remove,selected,notice);
        apply();
    }
    /**
     * 見せる画面を選ぶ。2 つ目が無いときは 1 つ目のまま。
     * <p>
     * Selects the screen to show. Without a second group it stays on the first.
     * @param index 枠の番号。The slot number.
     */
    void select(int index){
        if(index==1&&attached==null)return;
        selected=index==1?1:0;
        choices=new Choices(choices.second,choices.add,choices.remove,selected,choices.notice);
        apply();
    }
    /**
     * 画面（ペイン）を開いたか閉じたか。
     * <p>
     * Whether the pane is open or closed.
     * @param value 開いていれば true。True when open.
     */
    void shown(boolean value){shown=value;apply();}
    /**
     * 今の選択肢。
     * <p>
     * The current choices.
     */
    Choices choices(){return choices;}
    /**
     * ATAK を閉じるときに、預かったままの Proxy と結んでいる Proxy をすべて外して空にする（あとから画面へ何も渡さず、QR の画素は消す）。
     * <p>
     * When ATAK closes, detaches and drops every Proxy still kept and the attached one (nothing reaches the screen afterwards, and QR pixels are wiped).
     */
    void close(){
        for(Proxy proxy:proxies.values())proxy.detach();
        proxies.clear();
        if(attachedProxy!=null){attachedProxy.detach();attachedProxy=null;}
        selectAdded=false;pendingAdd=0;
    }
    private void apply(){
        first.setVisible(shown&&selected==0);
        second.setVisible(shown&&selected==1&&attached!=null);
    }

    /**
     * 2 つ目の制御に渡す画面の代わり。画面に結ぶ前の表示を覚え、結んだら渡す。外したあとは何も渡さず、QR の画素は消す。
     * 画面の世代（screenEpoch）と前面か（foreground）は、結んでいるあいだだけ画面の値を返す。
     * <p>
     * A stand-in screen passed to the second controller. It remembers the render from before it is attached and passes it on attach. After detaching it passes nothing and wipes QR pixels.
     * The screen epoch (screenEpoch) and foreground state (foreground) return the screen's values only while attached.
     */
    static final class Proxy implements LanController.Ui {
        private final Object lock=new Object();
        private LanController.Ui target;
        private LanController.Status last;
        private boolean detached;

        private LanController.Ui target(){synchronized(lock){return target;}}
        void attach(LanController.Ui screen){
            LanController.Status pending;
            synchronized(lock){if(detached)return;target=screen;pending=last;last=null;}
            if(pending!=null)screen.render(pending);
        }
        void detach(){
            LanController.Ui previous;
            synchronized(lock){previous=target;target=null;last=null;detached=true;}
            if(previous!=null)previous.hideSensitive();
        }
        @Override public void render(LanController.Status status){
            LanController.Ui screen;
            synchronized(lock){screen=target;if(screen==null&&!detached)last=status;}
            if(screen!=null)screen.render(status);
        }
        @Override public void qr(byte[] pixels){LanController.Ui screen=target();if(screen==null)Crypto.wipe(pixels);else screen.qr(pixels);}
        @Override public void adminBackupQr(byte[] pixels){LanController.Ui screen=target();if(screen==null)Crypto.wipe(pixels);else screen.adminBackupQr(pixels);}
        @Override public void peerQr(byte[] pixels){LanController.Ui screen=target();if(screen==null)Crypto.wipe(pixels);else screen.peerQr(pixels);}
        @Override public void hideSensitive(){LanController.Ui screen=target();if(screen!=null)screen.hideSensitive();}
        @Override public long screenEpoch(){LanController.Ui screen=target();return screen==null?0:screen.screenEpoch();}
        @Override public boolean foreground(){LanController.Ui screen=target();return screen!=null&&screen.foreground();}
        @Override public void confirmUnknown(Object token,int count){LanController.Ui screen=target();if(screen!=null)screen.confirmUnknown(token,count);}
        @Override public void hideManagementConfirmation(){LanController.Ui screen=target();if(screen!=null)screen.hideManagementConfirmation();}
        @Override public void confirmManagement(Object token,String title,String text){LanController.Ui screen=target();if(screen!=null)screen.confirmManagement(token,title,text);}
        @Override public void namingWait(Object token){LanController.Ui screen=target();if(screen!=null)screen.namingWait(token);}
        @Override public void inputLabel(Object token){LanController.Ui screen=target();if(screen!=null)screen.inputLabel(token);}
        @Override public void chooseManagement(Object token,String title,List<LanController.NamedChoice> choices){
            LanController.Ui screen=target();if(screen!=null)screen.chooseManagement(token,title,choices);
        }
    }
}
