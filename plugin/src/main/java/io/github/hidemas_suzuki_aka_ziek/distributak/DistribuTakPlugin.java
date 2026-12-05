// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.Button;
import com.atak.plugins.impl.AbstractPlugin;
import com.atak.plugins.impl.AbstractPluginTool;
import com.atak.plugins.impl.PluginContextProvider;
import com.atakmap.android.ipc.AtakBroadcast.DocumentedIntentFilter;
import com.atakmap.android.maps.AbstractMapComponent;
import com.atakmap.android.maps.MapView;
import gov.tak.api.plugin.IServiceController;
import gov.tak.api.ui.IHostUIService;
import gov.tak.api.ui.Pane;
import gov.tak.api.ui.PaneBuilder;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntSupplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.Blake2sDigest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.util.encoders.Hex;

/** ツール一覧から、Wi-Fi LANの試験画面を開く。 */
public final class DistribuTakPlugin extends AbstractPlugin {
    private static final String TAG = "DistribuTAK";
    private static final String OPEN = "io.github.hidemas_suzuki_aka_ziek.distributak.OPEN";

    public DistribuTakPlugin(IServiceController services) {
        this(services, services.getService(PluginContextProvider.class).getPluginContext());
    }
    private DistribuTakPlugin(IServiceController services, Context context) {
        super(services, new Tool(context), new Component(services.getService(IHostUIService.class)));
    }
    private static final class Tool extends AbstractPluginTool {
        Tool(Context context) {
            super(context, "DistribuTAK", "Wi-Fi LAN の試験", context.getDrawable(R.drawable.distributak_icon), OPEN);
        }
    }
    private static final class Component extends AbstractMapComponent {
        private final IHostUIService hostUI;
        private Pane pane;
        private AlertDialog dialog;
        private LanScreen screen,secondScreen;
        private GroupView view;
        private GroupBar bar;
        private LanGroups groups;
        // 1 つ目の制御。LanGroups を作る途中で失敗しても閉じられるように、フィールドに持つ。
        // The first controller, kept in a field so it can be closed even if building LanGroups fails.
        private LanController first;

        Component(IHostUIService hostUI) { this.hostUI = hostUI; }
        @Override public void onCreate(Context context, Intent intent, MapView map) {
            Context host = map.getContext();
            screen = new LanScreen(host);
            secondScreen = new LanScreen(host);
            // 画面の上に、どちらのグループの画面かの見出しを出す（消去の確かめの窓にも使う）。
            // A heading on top of each screen tells which group it is (also used in the erase confirmation).
            screen.heading(GroupBar.FIRST);
            secondScreen.heading(GroupBar.SECOND);
            GroupView switcher = new GroupView(screen, secondScreen);
            view = switcher;
            bar = new GroupBar(host, view);
            // ATAK の口と柵は、端末で 1 つのハブにまとめ、グループごとの口を渡す（04 §8.4 段 3・段 4）。
            // The ATAK port and fence are gathered into one hub per device, which hands out a port per group (04 §8.4 stages 3 and 4).
            CotHub hub = AndroidLanRuntime.hub(map);
            // メモリの上限を分ける数は、LanGroups ができてからその数を読む（9 章の 39 b）。
            // The divisor for memory limits reads LanGroups' count once it exists (chapter 9 item 39 b).
            // 1 つ目は立ち直りより先に同期を始めるので、目録にある枠の数を先に読む（目録は書き換えない）。
            // The first group starts sync before recovery, so the number of listed slots is read first (the inventory is not rewritten).
            int listed = AndroidStateStore.listedGroups(host);
            AtomicReference<LanGroups> holder = new AtomicReference<>();
            IntSupplier share = () -> { LanGroups value = holder.get(); return value == null ? listed : value.share(); };
            // 1 つ目は今のとおり作る。2 つ目が無いときの動きは今と同じ。
            // The first group is built as today. Without a second group the behavior is unchanged.
            first = AndroidLanRuntime.create(host, screen, DistribuTakPlugin::checkBouncyCastleLoader,
                    GroupSlot.of(host.getApplicationContext().getNoBackupFilesDir(), 0), hub.port(0), share);
            screen.attach(first);
            Handler main = new Handler(Looper.getMainLooper());
            // 2 つ目の制御には画面の代わりの Proxy を渡し、画面に結ぶのは画面のスレッドで読み直したとき。
            // The second controller gets a Proxy instead of the screen; it is attached to the screen when the screen thread rereads.
            groups = new LanGroups(first, AndroidStateStore.groupSlots(host), slot -> {
                GroupView.Proxy proxy = switcher.proxy();
                LanController controller = AndroidLanRuntime.create(host, proxy, DistribuTakPlugin::checkBouncyCastleLoader, slot, hub.port(slot.index), share);
                switcher.bind(controller, proxy);
                return controller;
            }, AndroidLanRuntime.tasks("distributak-groups"), task -> main.post(() -> { task.run(); refreshBar(); }), listed);
            holder.set(groups);
            // 2 つ目の画面の「消去」は、枠ごと外す（04 §8.4）。1 つ目の消去は今のまま。
            // The second screen's "erase" removes the whole slot (04 §8.4). The first group's erase is unchanged.
            secondScreen.eraseWith(GroupBar.REMOVE_TITLE, GroupBar.REMOVE_MESSAGE, () -> groups.remove(1));
            bar.attach(groups);
            groups.start();
            registerReceiver(context, new BroadcastReceiver() {
                @Override public void onReceive(Context host, Intent event) {
                    if (OPEN.equals(event.getAction())) open(map.getContext());
                }
            }, new DocumentedIntentFilter(OPEN));
        }
        private void open(Context context) {
            view.shown(true);
            if (pane != null) { hostUI.showPane(pane, null); return; }
            if (dialog != null) { dialog.show(); return; }
            android.widget.ScrollView scroll = new android.widget.ScrollView(context);
            // 上にグループの切り替えの帯、その下に選んだグループの画面を置く。
            // The group switching strip sits on top, with the selected group's screen below.
            android.widget.LinearLayout content = new android.widget.LinearLayout(context);
            content.setOrientation(android.widget.LinearLayout.VERTICAL);
            content.addView(bar.root); content.addView(screen.root); content.addView(secondScreen.root);
            scroll.addView(content);
            Button close = new Button(context); close.setText("閉じる"); content.addView(close);
            if (hostUI != null) {
                pane = new PaneBuilder(scroll)
                        .setMetaValue(Pane.RELATIVE_LOCATION, Pane.Location.Right)
                        .setMetaValue(Pane.PREFERRED_WIDTH_RATIO, 0.5)
                        .setMetaValue(Pane.PREFERRED_HEIGHT_RATIO, 1.0)
                        .setMetaValue(Pane.PANE_NAME, "DistribuTAK")
                        .setMetaValue(Pane.RETAIN, true).build();
                close.setOnClickListener(clicked -> { view.shown(false); hostUI.closePane(pane); });
                hostUI.showPane(pane, null);
            } else {
                dialog = new AlertDialog.Builder(context).setTitle("DistribuTAK").setView(scroll).create();
                dialog.setOnDismissListener(ignored -> view.shown(false));
                close.setOnClickListener(clicked -> dialog.dismiss()); dialog.show();
            }
        }
        @Override protected void onDestroyImpl(Context context, MapView map) {
            if (screen != null) screen.close();
            if (secondScreen != null) secondScreen.close();
            // すべてのグループの制御（1 つ目を含む）と、LanGroups の作業スレッドを閉じる。
            // Closes every group's controller (including the first) and LanGroups' worker.
            // 1 つ目を先に直接閉じる（LanGroups の作業スレッドに仕事が残っていても、すぐに止まる）。LanGroups が閉じるときの 2 回目の close は何もしない。
            // The first group is closed directly first (it stops right away even if work remains on the LanGroups worker). The second close from LanGroups does nothing.
            LanGroups.closeAll(first, groups);
            if (view != null) view.close();
            if (pane != null) hostUI.closePane(pane);
            if (dialog != null) dialog.dismiss();
            pane = null; dialog = null; screen = null; secondScreen = null; groups = null; bar = null; view = null; first = null;
        }
        // 帯を読み直す。失敗しても ATAK の main へ例外を出さない（固定文だけを記録する）。
        // Rereads the strip. A failure never throws into ATAK's main thread (only a fixed text is logged).
        private void refreshBar() {
            try { if (bar != null) bar.refresh(); }
            catch (RuntimeException e) { Log.i(TAG, "GROUP_BAR_REFRESH_FAILED"); }
        }
    }

    private static void checkBouncyCastleLoader() {
        ClassLoader pluginLoader = DistribuTakPlugin.class.getClassLoader();
        if (Crypto.class.getClassLoader() != pluginLoader) throw new IllegalStateException("core class loader");
        Class<?>[] classes = {Blake2sDigest.class, SHA256Digest.class, HMac.class, ChaCha20Poly1305.class,
                AESEngine.class, GCMBlockCipher.class, HKDFBytesGenerator.class, AEADParameters.class,
                X25519.class, Ed25519.class, Hex.class, KeyParameter.class, HKDFParameters.class,
                AEADCipher.class, InvalidCipherTextException.class, Digest.class,
                org.bouncycastle.util.Arrays.class};
        boolean matched = true;
        for (Class<?> type : classes) {
            ClassLoader loader = type.getClassLoader();
            boolean same = loader == pluginLoader;
            Log.i(TAG, "Bouncy Castle loader: " + type.getName() + " pluginOwned=" + same + " loader=" + loader);
            matched &= same;
        }
        if (!matched) throw new IllegalStateException("Bouncy Castle class loader conflict");
        Log.i(TAG, "Bouncy Castle loader PASS: checked classes belong to plugin class loader");
    }
}
