// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.drawable.BitmapDrawable;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.util.Arrays;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;

/** 秘密のDialogと公開状態のPaneの内容。 */
final class LanScreen implements GroupView.Screen,AutoCloseable {
    final LinearLayout root;
    private final Context context;
    private final Activity activity;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final TextView state;
    private final Button create,scan,invite,reinvite,connect,send,stop,portButton,erase,dhtRescan,removeUnknown;
    private final Button fenceTest,fenceOnlyTest,fenceBroadcastTest,fenceServersTest,fenceAnyTest,fenceTakServerTest;
    private final Button rotateKey,namePeer,adminBackup,readBackup,stageTwo,showPeer,readPeer;
    private final Button requestAdmin,approveAdmin,offerAdmin,removeAdmin,revokeMember,renamePeer;
    private EditText labelInput;
    private final EditText port;
    private LanController controller;
    private Dialog sensitive,managementConfirmation;
    private ImageView qrView;
    private Bitmap bitmap;
    private QrCamera<?> camera;
    // 読む QR の種類（招待・控え・メンバーを探す QR）。権限を待つ間も覚える。
    // The kind of QR code being read (invitation, backup or peer discovery). It is kept while waiting for permission.
    private static final int SCAN_INVITATION=0,SCAN_BACKUP=1,SCAN_PEER=2;
    private int scanKind;
    private SensitivePanel panel;
    private final View.OnLayoutChangeListener windowLayout=(view,l,t,r,b,ol,ot,or,ob)->runMain(()->{if(panel!=null)panel.fit();});
    private boolean closed,permissionPending,visible=true;
    private volatile long sensitiveGeneration;
    private boolean resumed;
    private LanController.Ticket permissionTicket;
    private LanController.Status last;
    // 消去のボタンの代わりの動き（2 つ目のグループでは枠ごと外す。04 §8.4）。null なら今の消去。
    // A replacement action for the erase button (the second group removes its whole slot; 04 §8.4). Null means the current erase.
    private Runnable eraseAction;
    private String eraseTitle,eraseMessage;
    private final Application.ActivityLifecycleCallbacks lifecycle=new Application.ActivityLifecycleCallbacks(){
        public void onActivityCreated(Activity a,Bundle b){}
        public void onActivityStarted(Activity a){}
        public void onActivityResumed(Activity a){runMain(()->{if(a==activity){resumed=true;if(permissionPending)checkPermission();}});}
        public void onActivityPaused(Activity a){runMain(()->{if(a==activity){
            // 権限のDialogによる一時停止でも画像は消す。復帰後に許否だけを調べる。
            resumed=false;boolean requested=permissionPending;var ticket=permissionTicket;
            hideSensitive();permissionPending=requested;permissionTicket=ticket;
        }});}
        public void onActivityStopped(Activity a){runMain(()->{if(a==activity)hideSensitive();});}
        public void onActivitySaveInstanceState(Activity a,Bundle b){}
        public void onActivityDestroyed(Activity a){runMain(()->{if(a==activity)close();});}
    };
    LanScreen(Context context) {
        this.context=context;activity=activity(context);resumed=activity!=null&&!activity.isFinishing();root=new LinearLayout(context){
            @Override protected void onVisibilityChanged(View changed,int visibility){super.onVisibilityChanged(changed,visibility);if(visibility!=View.VISIBLE)hideSensitive();}
            @Override protected void onWindowVisibilityChanged(int visibility){super.onWindowVisibilityChanged(visibility);if(visibility!=View.VISIBLE)hideSensitive();}
            @Override protected void onDetachedFromWindow(){hideSensitive();super.onDetachedFromWindow();}
        };root.setOrientation(LinearLayout.VERTICAL);
        int padding=(int)(12*context.getResources().getDisplayMetrics().density);root.setPadding(padding,padding,padding,padding);
        state=new TextView(context);root.addView(state);
        create=button("グループを作る",()->controller.create());scan=button("招待を読む",()->requestScan(SCAN_INVITATION));
        invite=button("招待QRを出す",()->{hideSensitive();controller.showInvitation(controller.ticket(),Math.min(1024,mediaEdge()));});connect=button("接続する",()->controller.connect());
        reinvite=button("相手を入り直させる",()->{hideSensitive();controller.showRejoinInvitation(controller.ticket(),Math.min(1024,mediaEdge()));});
        send=button("試験DATAを1回送る",()->controller.sendTest());stop=button("通信を止める",()->controller.disconnect());
        dhtRescan=button("DHTを探し直す",()->controller.rescanDht());
        removeUnknown=button("対応のない管理者をすべて外す",()->controller.removeUnknown(controller.ticket()));
        rotateKey=button("グループの鍵を入れ替える",()->controller.rotateKey(controller.ticket()));
        namePeer=button("呼び名を付ける",()->controller.namePeer(controller.ticket()));
        // 控えはカメラだけで読む。戻せるのはすでにメンバーの端末だけ（04 §8.1）。
        // The backup is read only with the camera. Only a device that is already a member can restore (04 §8.1).
        readBackup=button("管理者の鍵の控えを読む",()->requestScan(SCAN_BACKUP));
        stageTwo=button("段階 2 へ進む",()->controller.beginStageTwo(controller.ticket()));
        // 管理者の鍵の控えは、はっきり押したときだけ出す（04 §8.1）。
        // The administrator key backup is shown only on an explicit press (04 §8.1).
        adminBackup=button("管理者の鍵の控えを出す",()->{hideSensitive();controller.showAdminBackup(controller.ticket(),Math.min(1024,mediaEdge()));});
        // メンバーを探す QR は、メンバーも管理者も出せて読める。読むのはカメラだけ（04 §5.2）。
        // Both members and administrators can show and read the peer discovery QR code. It is read only with the camera (04 §5.2).
        showPeer=button("メンバーを探す QR を出す",()->{hideSensitive();controller.showPeerQr(controller.ticket(),Math.min(1024,mediaEdge()));});
        readPeer=button("メンバーを探す QR を読む",()->requestScan(SCAN_PEER));
        renamePeer=button("呼び名を変える",()->controller.chooseManagement(controller.ticket(),LanController.ManagementAction.RENAME));
        requestAdmin=button("管理者の権限をリクエスト",()->controller.requestAdministration(controller.ticket()));
        approveAdmin=button("認める",()->controller.chooseManagement(controller.ticket(),LanController.ManagementAction.APPROVE));
        offerAdmin=button("管理者にする",()->controller.chooseManagement(controller.ticket(),LanController.ManagementAction.OFFER));
        removeAdmin=button("管理者から外す",()->controller.chooseManagement(controller.ticket(),LanController.ManagementAction.REMOVE));
        revokeMember=button("メンバーを取り消す",()->controller.chooseManagement(controller.ticket(),LanController.ManagementAction.REVOKE));
        fenceTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTで柵を確かめる",()->controller.debugFence()));
        fenceOnlyTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTで柵だけを確かめる",()->controller.debugFenceOnly()));
        fenceBroadcastTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTを broadcast で送らせる",()->controller.debugFenceSend(CotPort.Send.BROADCAST)));
        fenceServersTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTを servers で送らせる",()->controller.debugFenceSend(CotPort.Send.SERVERS)));
        fenceAnyTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTを ANY で送らせる",()->controller.debugFenceSend(CotPort.Send.ANY)));
        fenceTakServerTest=CotFixtureControl.button(BuildConfig.DEBUG,()->button("架空のCoTを TAK_SERVER で送らせる",()->controller.debugFenceSend(CotPort.Send.TAK_SERVER)));
        port=new EditText(context);port.setInputType(InputType.TYPE_CLASS_NUMBER);port.setHint("UDPポート 49152〜65535");root.addView(port);
        portButton=button("ポートを保存",()->{
            try{int value=Integer.parseInt(port.getText().toString());LanSupport.port(value,new java.util.Random());controller.setPort(value);}
            catch(RuntimeException e){Toast.makeText(context,"49152〜65535の番号を入れてください",Toast.LENGTH_SHORT).show();}
        });
        // このグループへ自分の位置を送るかを選ぶ（AC#5。04 §8.4・9 章の 43）。押すたびに切り替わり、枠の position.bin に保存する。
        // Chooses whether the own position is sent to this group (AC#5; 04 §8.4, chapter 9 item 43). Each press toggles it and saves it in the slot's position.bin.
        positionButton=button(POSITION_OFF_BUTTON,()->controller.sendPosition(last==null||!last.position));
        erase=button("消去",()->{
            Runnable action=eraseAction;
            if(action!=null){
                new AlertDialog.Builder(context).setTitle(eraseTitle).setMessage(eraseMessage)
                        .setNegativeButton("戻る",null).setPositiveButton("消去",(dialog,which)->runMain(()->{hideSensitive();action.run();})).show();
                return;
            }
            new AlertDialog.Builder(context).setTitle((heading==null?"":heading+"の")+"鍵と所属を消去します")
                .setMessage("通信を止め、鍵とグループの記録を消します。消去後は別のグループを作るか、新しい招待を読んでください。")
                .setNegativeButton("戻る",null).setPositiveButton("消去",(dialog,which)->runMain(()->{hideSensitive();controller.erase();})).show();
        });
        if(activity!=null){activity.getApplication().registerActivityLifecycleCallbacks(lifecycle);activity.getWindow().getDecorView().addOnLayoutChangeListener(windowLayout);}
    }
    @Override public void attach(LanController controller){this.controller=controller;}
    /**
     * 制御から外す。秘密の窓を閉じ、ボタンを押せないようにする（2 つ目のグループを消去したとき。04 §8.4）。
     * <p>
     * Detaches from the controller, closes secure windows and disables the buttons (when the second group is erased; 04 §8.4).
     */
    @Override public void detach(){
        hideSensitive();controller=null;
        // 外したグループのポートの番号を入力欄に残さない（04 §8.4）。
        // The removed group's port number does not stay in the input field (04 §8.4).
        port.setText("");
        render(new LanController.Status("",false,false,false,false,true,false,false,false,0,false,false));
        last=null;
    }
    /**
     * 消去のボタンの動きを差し替える（2 つ目のグループは LanGroups.remove で枠ごと外す。04 §8.4）。
     * <p>
     * Replaces the erase button's action (the second group removes its whole slot through LanGroups.remove; 04 §8.4).
     * @param title 確かめる窓の題。The confirmation title.
     * @param message 確かめる窓の文。The confirmation text.
     * @param action 消去を確かめたときの動き。The action after confirming.
     */
    void eraseWith(String title,String message,Runnable action){eraseTitle=title;eraseMessage=message;eraseAction=action;}
    private void runMain(Runnable action){if(controller!=null)controller.runMain(action);else action.run();}
    private void postMain(Runnable action){main.post(()->runMain(action));}
    private void laterMain(Runnable action,long delay){main.postDelayed(()->runMain(action),delay);}
    private Button positionButton;
    // このグループの見出し（「1 つ目のグループ」など。04 §8.4）。null なら出さない。
    // This group's heading (such as "the first group"; 04 §8.4). Null shows none.
    private String heading;
    /**
     * 画面の上にグループの見出しを出す。消去の確かめの窓の題にも入れる（04 §8.4）。
     * <p>
     * Shows the group heading on top of the screen. It is also put in the erase confirmation title (04 §8.4).
     * @param title 見出し。The heading.
     */
    void heading(String title){
        heading=title;
        TextView view=new TextView(context);view.setText(title);view.setTextSize(18);root.addView(view,0);
    }
    private Button button(String title,Runnable action){Button button=new Button(context);button.setText(title);button.setEnabled(false);root.addView(button);button.setOnClickListener(view->{if(controller!=null)runMain(action);});return button;}
    private static Activity activity(Context context) {
        for(int n=0;n<16&&context!=null;n++) {
            if(context instanceof Activity)return (Activity)context;
            if(!(context instanceof ContextWrapper))return null;
            Context next=((ContextWrapper)context).getBaseContext();if(next==context)return null;context=next;
        }return null;
    }
    @Override public void render(LanController.Status status) {
        if(closed)return;last=status;state.setText(status.text);boolean usable=status.ready&&status.operationsReady&&!status.busy;
        create.setEnabled(usable&&status.wifi&&StoreRecovery.canCreate(status.member,status.erasing));scan.setEnabled(usable&&status.wifi&&(StoreRecovery.canJoin(status.member)||status.rejoin));
        reinvite.setEnabled(usable&&status.wifi&&status.reinvite);
        invite.setEnabled(usable&&status.wifi&&status.admin);connect.setEnabled(usable&&status.wifi&&status.member);
        send.setEnabled(usable&&status.wifi&&status.member&&status.running);stop.setEnabled(usable&&status.running);
        dhtRescan.setEnabled(usable&&status.wifi&&status.running&&status.dht);
        removeUnknown.setVisibility(status.unknown>0?View.VISIBLE:View.GONE);
        removeUnknown.setEnabled(usable&&status.wifi&&status.running&&status.unknown>0);
        boolean management=usable&&status.wifi&&status.running&&status.managementAdmin;
        adminBackup.setEnabled(usable&&status.backup);
        readBackup.setEnabled(usable&&status.wifi&&status.restore);
        showPeer.setEnabled(usable&&status.wifi&&status.peer);readPeer.setEnabled(usable&&status.wifi&&status.peer);
        stageTwo.setVisibility(status.stageTwo?View.VISIBLE:View.GONE);stageTwo.setEnabled(usable&&status.wifi&&status.stageTwo);
        rotateKey.setEnabled(management);namePeer.setEnabled(management);renamePeer.setEnabled(management);
        approveAdmin.setEnabled(management);offerAdmin.setEnabled(management);removeAdmin.setEnabled(management);revokeMember.setEnabled(management);
        requestAdmin.setEnabled(usable&&status.wifi&&status.running&&status.member&&!status.managementAdmin);
        if(fenceTest!=null)fenceTest.setEnabled(usable&&status.running);
        if(fenceOnlyTest!=null)fenceOnlyTest.setEnabled(usable&&status.running);
        if(fenceBroadcastTest!=null)fenceBroadcastTest.setEnabled(usable&&status.running);
        if(fenceServersTest!=null)fenceServersTest.setEnabled(usable&&status.running);
        if(fenceAnyTest!=null)fenceAnyTest.setEnabled(usable&&status.running);
        if(fenceTakServerTest!=null)fenceTakServerTest.setEnabled(usable&&status.running);
        portButton.setEnabled(usable&&!status.running);port.setEnabled(usable&&!status.running);
        positionButton.setText(status.position?POSITION_OFF_BUTTON:POSITION_ON_BUTTON);positionButton.setEnabled(usable&&status.positionChoice);
        if(!port.hasFocus()&&status.port!=0)port.setText(Integer.toString(status.port));erase.setEnabled(!status.busy);
        if(!status.wifi)hideSensitive();
    }
    @Override public void confirmUnknown(Object token,int count){
        if(!foreground()) {controller.cancelManagement();return;}
        hideManagementConfirmation();
        var next=new AlertDialog.Builder(context).setTitle("対応のない管理者をすべて外しますか")
                .setMessage("対象: "+count+" 件。切り替えを確かめてから全員を外します。")
                .setNegativeButton("戻る",(dialog,which)->controller.cancelManagement())
                .setPositiveButton("すべて外す",(dialog,which)->{hideManagementConfirmation();controller.confirmUnknown(token);}).create();
        managementConfirmation=next;
        next.setOnCancelListener(dialog->controller.cancelManagement());
        next.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);next.show();
    }
    @Override public void hideManagementConfirmation(){
        if(labelInput!=null){labelInput.setText("");labelInput=null;}
        Dialog previous=managementConfirmation;managementConfirmation=null;
        if(previous!=null){previous.setOnCancelListener(null);previous.dismiss();}
    }
    @Override public void confirmManagement(Object token,String title,String text){
        if(!foreground()){controller.cancelManagement();return;}
        hideManagementConfirmation();
        var next=new AlertDialog.Builder(context).setTitle(title).setMessage(text)
                .setNegativeButton("戻る",(dialog,which)->controller.cancelManagement())
                .setPositiveButton("確かめて進む",(dialog,which)->{hideManagementConfirmation();controller.confirmManagement(token);}).create();
        showManagement(next);
    }
    private void showManagement(AlertDialog next){
        managementConfirmation=next;next.setOnCancelListener(dialog->{hideManagementConfirmation();controller.cancelManagement();});
        next.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);next.show();
    }
    @Override public void namingWait(Object token){
        if(!foreground()){controller.cancelManagement();return;}
        hideManagementConfirmation();
        showManagement(new AlertDialog.Builder(context).setTitle("呼び名を付ける相手を確かめます")
                .setMessage("もう一度、相手に切断して接続し直してもらってください。接続の変化が1件だけなら確認へ進みます。この方法は、暗号で本人の身元を保証するものではありません。")
                .setNegativeButton("戻る",(dialog,which)->controller.cancelManagement()).create());
    }
    @Override public void inputLabel(Object token){
        if(!foreground()){controller.cancelManagement();return;}
        hideManagementConfirmation();var input=new EditText(context);labelInput=input;
        input.setSaveEnabled(false);input.setSaveFromParentEnabled(false);
        input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        if(Build.VERSION.SDK_INT>=26)input.setImeOptions(input.getImeOptions()|android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        if(Build.VERSION.SDK_INT>=26)input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        var next=new AlertDialog.Builder(context).setTitle("端末の中だけで使う呼び名")
                .setMessage("32文字・128バイト以内で入力してください。ほかの端末には送りません。")
                .setView(input).setNegativeButton("戻る",(dialog,which)->{hideManagementConfirmation();controller.cancelManagement();})
                .setPositiveButton("確かめる",null).create();showManagement(next);
        next.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view->{
            String label=input.getText().toString();
            try{LocalLabels.validate(label);}
            catch(IllegalArgumentException invalid){input.setError("呼び名を確かめてください");return;}
            hideManagementConfirmation();controller.setLabel(token,label);
        });
    }
    @Override public void chooseManagement(Object token,String title,java.util.List<LanController.NamedChoice> choices){
        if(!foreground()){controller.cancelManagement();return;}
        hideManagementConfirmation();String[] labels=new String[choices.size()];
        for(int i=0;i<labels.length;i++)labels[i]=choices.get(i).label;
        showManagement(new AlertDialog.Builder(context).setTitle(title).setItems(labels,(dialog,which)->{
            Object selected=choices.get(which).token;hideManagementConfirmation();controller.selectManagement(token,selected);
        }).setNegativeButton("戻る",(dialog,which)->controller.cancelManagement()).create());
    }
    private Dialog dialog(LinearLayout content) {
        Dialog dialog=new Dialog(context);dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);dialog.setContentView(content);
        Window window=dialog.getWindow();if(window==null)throw new IllegalStateException("画面を開けません");
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);dialog.setOnDismissListener(ignored->runMain(this::hideSensitive));return dialog;
    }
    private int[] windowSize(){
        var metrics=context.getResources().getDisplayMetrics();
        View decor=activity==null?root.getRootView():activity.getWindow().getDecorView();
        return new int[]{decor.getWidth()>0?decor.getWidth():metrics.widthPixels,decor.getHeight()>0?decor.getHeight():metrics.heightPixels};
    }
    private int mediaEdge(){var size=windowSize();return CameraGeometry.mediaEdge(size[0],size[1],context.getResources().getDisplayMetrics().density);}
    private final class SensitivePanel {
        final LinearLayout root=new LinearLayout(context),controls=new LinearLayout(context);
        final FrameLayout media=new FrameLayout(context);
        SensitivePanel(String title){
            int padding=Math.round(8*context.getResources().getDisplayMetrics().density);root.setPadding(padding,padding,padding,padding);
            controls.setOrientation(LinearLayout.VERTICAL);TextView text=new TextView(context);text.setText("DistribuTAK\n"+title);controls.addView(text);
            Button close=new Button(context);close.setText("閉じる");close.setOnClickListener(view->runMain(LanScreen.this::hideSensitive));controls.addView(close);
            root.addView(media,new LinearLayout.LayoutParams(1,1));root.addView(controls,new LinearLayout.LayoutParams(-1,-2));fit();
        }
        void fit(){
            var size=windowSize();boolean horizontal=size[0]>size[1];int edge=mediaEdge();
            root.setOrientation(horizontal?LinearLayout.HORIZONTAL:LinearLayout.VERTICAL);
            var layout=media.getLayoutParams();if(layout.width!=edge||layout.height!=edge){layout.width=edge;layout.height=edge;media.setLayoutParams(layout);}
            var control=(LinearLayout.LayoutParams)controls.getLayoutParams();int width=horizontal?0:LinearLayout.LayoutParams.MATCH_PARENT;float weight=horizontal?1:0;
            if(control.width!=width||control.weight!=weight){control.width=width;control.weight=weight;controls.setLayoutParams(control);}
        }
    }
    private void showPanel(){
        sensitive=dialog(panel.root);sensitive.show();sensitive.getWindow().setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.WRAP_CONTENT);panel.fit();
    }
    @Override public long screenEpoch(){return sensitiveGeneration;}
    @Override public boolean foreground(){return !closed&&visible&&resumed&&activity!=null&&!activity.isFinishing()
            &&root.isAttachedToWindow()&&root.isShown()&&root.getWindowVisibility()==View.VISIBLE;}
    @Override public void qr(byte[] pixels) {showQr("招待QR。対面の相手だけに見せてください。60秒で消えます。",pixels);}
    // 管理者の鍵の控えの注意（04 §8.1。画面には「パスワードの管理アプリ」と書く）。
    // Notices for the administrator key backup (04 §8.1; the screen says "password manager app").
    static final String BACKUP_NOTICE="管理者の鍵の控えのQR。招待と同じく、対面の相手か、相手を確かめられる経路だけで渡してください。60秒で消えます。\n"
            +"・画面に出している間は、人に見せないでください。\n"
            +"・画面を写したときは、写した画像がAndroidのギャラリーと写真のクラウドのバックアップに残ることがあります。パスワードの管理アプリに添付したら、端末とクラウドの両方から消してください。\n"
            +"・QRを別のアプリで読み取って、その文字列をパスワードの管理アプリに貼り付けたときは、文字列がクリップボードに残ることがあります。貼り付けたあと、クリップボードを消してください。";
    @Override public void adminBackupQr(byte[] pixels) {showQr(BACKUP_NOTICE,pixels);}
    // メンバーを探す QR の文（04 §5.2）。秘密は入らないので 60 秒では消さない。閉じる・隠れる・Wi-Fi が切れるでは消す。
    // Text for the peer discovery QR code (04 §5.2). It holds no secret, so it is not cleared after 60 seconds; it is cleared on close, hide or Wi-Fi loss.
    // 位置を送るかを選ぶボタンの文（9 章の 43）。
    // The labels of the position choice button (chapter 9 item 43).
    static final String POSITION_OFF_BUTTON="このグループへ自分の位置を送らない";
    static final String POSITION_ON_BUTTON="このグループへ自分の位置を送る";
    static final String PEER_NOTICE="メンバーを探す QR。同じグループのメンバーに読んでもらってください。";
    @Override public void peerQr(byte[] pixels) {showQr(PEER_NOTICE,pixels,false);}
    private void showQr(String title,byte[] pixels) {showQr(title,pixels,true);}
    private void showQr(String title,byte[] pixels,boolean expires) {
        try {
            clearSensitive();if(!foreground())return;
            panel=new SensitivePanel(title);
            int side=(int)Math.sqrt(pixels.length);if(side*side!=pixels.length)throw new IllegalArgumentException("QRの画素数が違います");
            int[] colors=new int[pixels.length];
            try {
                for(int i=0;i<colors.length;i++)colors[i]=(pixels[i]&255)==0?0xff000000:0xffffffff;
                bitmap=Bitmap.createBitmap(side,side,Bitmap.Config.ARGB_8888);bitmap.setDensity(Bitmap.DENSITY_NONE);
                bitmap.setPixels(colors,0,side,0,0,side,side);
            }finally{Arrays.fill(colors,0);}
            qrView=new ImageView(context);var drawable=new BitmapDrawable(context.getResources(),bitmap);drawable.setFilterBitmap(false);drawable.setAntiAlias(false);drawable.setDither(false);
            qrView.setScaleType(ImageView.ScaleType.FIT_CENTER);qrView.setImageDrawable(drawable);
            panel.media.addView(qrView,new FrameLayout.LayoutParams(-1,-1));showPanel();long epoch=sensitiveGeneration;
            if(expires)laterMain(()->{if(epoch==sensitiveGeneration)hideSensitive();},60_000);
        }finally{Crypto.wipe(pixels);}
    }
    private void requestScan(int kind) {
        hideSensitive();scanKind=kind;
        if(activity==null){Toast.makeText(context,"ATAKの画面を取得できません",Toast.LENGTH_SHORT).show();return;}
        LanController.Ticket ticket=controller.ticket();if(!controller.accepts(ticket))return;
        if(context.checkSelfPermission(Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED){startCamera(ticket,kind);return;}
        try {
            var info=context.getPackageManager().getPackageInfo(context.getPackageName(),PackageManager.GET_PERMISSIONS);
            if(info.requestedPermissions==null||!Arrays.asList(info.requestedPermissions).contains(Manifest.permission.CAMERA)) {
                Toast.makeText(context,"ATAKのカメラ権限が不足しています",Toast.LENGTH_LONG).show();return;
            }
            permissionTicket=ticket;permissionPending=true;activity.requestPermissions(new String[]{Manifest.permission.CAMERA},0x4454);
            long epoch=sensitiveGeneration;
            laterMain(()->{if(permissionPending&&epoch==sensitiveGeneration)checkPermission();},1000);
        }catch(Exception e){permissionPending=false;Toast.makeText(context,"カメラの許可が必要です",Toast.LENGTH_LONG).show();}
    }
    private void checkPermission() {
        if(closed||!permissionPending)return;permissionPending=false;
        var ticket=permissionTicket;permissionTicket=null;
        if(context.checkSelfPermission(Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED)startCamera(ticket,scanKind);
        else Toast.makeText(context,"カメラの許可が必要です。許可してからもう一度押してください",Toast.LENGTH_LONG).show();
    }
    private void startCamera(LanController.Ticket ticket,int kind) {
        if(!controller.accepts(ticket)||last==null||!last.wifi)return;clearSensitive();
        panel=new SensitivePanel(kind==SCAN_BACKUP?"管理者の鍵の控えのQRをカメラで読み取ります。画像は保存しません。"
                :kind==SCAN_PEER?"メンバーを探す QR をカメラで読み取ります。画像は保存しません。":"招待QRをカメラで読み取ります。画像は保存しません。");
        TextView note=new TextView(context);panel.controls.addView(note);
        TextureView preview=new TextureView(context);panel.media.addView(preview,new FrameLayout.LayoutParams(-1,-1));
        showPanel();long epoch=sensitiveGeneration;
        java.util.function.Consumer<String> status=text->postMain(()->{if(!closed&&epoch==sensitiveGeneration)note.setText(text);});
        if(kind==SCAN_PEER)camera=QrCamera.peers(context,preview,value->postMain(()->{
            if(epoch!=sensitiveGeneration||!controller.accepts(ticket))return;
            clearSensitive();controller.findPeer(value,ticket);
        }),status);
        else if(kind==SCAN_BACKUP)camera=QrCamera.backups(context,preview,value->postMain(()->{
            try{
                if(epoch!=sensitiveGeneration||!controller.accepts(ticket)){value.close();return;}
                clearSensitive();controller.restoreAdministrator(value,ticket);
            }
            catch(RuntimeException e){value.close();throw e;}
        }),status);
        else camera=QrCamera.invitations(context,preview,invitation->postMain(()->{
            try{
                if(epoch!=sensitiveGeneration||!controller.accepts(ticket)){invitation.close();return;}
                clearSensitive();controller.join(invitation,ticket);
            }
            catch(RuntimeException e){invitation.close();throw e;}
        }),status);
        laterMain(()->{if(epoch==sensitiveGeneration)hideSensitive();},60_000);
    }
    @Override public void setVisible(boolean visible){
        this.visible=visible;
        // 選んでいないグループの画面は隠す（隠すと秘密の窓も閉じる）。
        // The screen of an unselected group is hidden (hiding also closes secure windows).
        root.setVisibility(visible?View.VISIBLE:View.GONE);
        if(!visible)hideSensitive();
    }
    @Override public void hideSensitive() {
        if(managementConfirmation!=null){hideManagementConfirmation();if(controller!=null)controller.cancelManagement();}
        sensitiveGeneration++;permissionPending=false;permissionTicket=null;clearSensitive();
    }
    private void clearSensitive(){
        if(camera!=null){QrCamera<?> previousCamera=camera;camera=null;SensitiveImage.attempt(previousCamera::close);}
        panel=null;Dialog previous=sensitive;sensitive=null;if(previous!=null){SensitiveImage.attempt(()->previous.setOnDismissListener(null));SensitiveImage.attempt(previous::dismiss);}
        ImageView view=qrView;qrView=null;Bitmap image=bitmap;bitmap=null;
        SensitiveImage.clear(()->{if(view!=null)view.setImageDrawable(null);},
                ()->{if(image!=null&&!image.isRecycled())image.eraseColor(0);},
                ()->{if(image!=null)image.recycle();});
    }
    @Override public void close(){if(closed)return;closed=true;hideSensitive();if(activity!=null){activity.getApplication().unregisterActivityLifecycleCallbacks(lifecycle);activity.getWindow().getDecorView().removeOnLayoutChangeListener(windowLayout);}}
}
