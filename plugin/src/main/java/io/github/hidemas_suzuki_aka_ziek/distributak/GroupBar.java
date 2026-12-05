// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.app.AlertDialog;
import android.content.Context;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * 画面の上に置く、グループの切り替えの帯（DTAK-13 段 4。04 §8.4）。1 つ目・2 つ目を選ぶ、2 つ目を足す、2 つ目を消去する、LanGroups の固定文を出す。
 * 何を押せるかは GroupView が LanGroups の値から決める。2 つ目を足したら、その画面の「グループを作る」「招待を読む」で新しいグループを作るか入る。
 * 画面のスレッドだけで使う。
 * <p>
 * The group switching strip at the top of the screen (DTAK-13 stage 4; 04 §8.4). It selects the first or second group, adds the second, erases the second, and shows LanGroups' fixed texts.
 * GroupView decides what can be pressed from LanGroups' values. After adding the second group, its screen's "create a group" and "read an invitation" create or join a new group.
 * Used only on the screen thread.
 */
final class GroupBar {
    static final String FIRST="1 つ目のグループ";
    static final String SECOND="2 つ目のグループ";
    static final String ADD="2 つ目のグループを足す";
    static final String REMOVE="2 つ目のグループを消去";
    static final String REMOVE_TITLE="2 つ目のグループを消去します";
    static final String REMOVE_MESSAGE="2 つ目のグループの通信を止め、鍵と記録を消します。1 つ目のグループには触れません。";
    final LinearLayout root;
    private final Context context;
    private final GroupView view;
    private final TextView notice;
    private final Button first,second,add,remove;
    private LanGroups groups;

    GroupBar(Context context,GroupView view){
        this.context=context;this.view=view;
        root=new LinearLayout(context);root.setOrientation(LinearLayout.VERTICAL);
        notice=new TextView(context);notice.setVisibility(View.GONE);root.addView(notice);
        first=button(FIRST,()->{view.select(0);refresh();});
        second=button(SECOND,()->{view.select(1);refresh();});
        // 押したらすぐ足すを押せなくする（結果が出るまで。2 回押しで「足せません」が残らないように）。
        // Adding is disabled right after the press (until the result arrives, so a double press never leaves "cannot add").
        add=button(ADD,()->{view.adding(groups);groups.add();refresh();});
        remove=button(REMOVE,this::confirmRemove);
    }
    private Button button(String title,Runnable action){
        Button button=new Button(context);button.setText(title);button.setEnabled(false);root.addView(button);
        button.setOnClickListener(clicked->{if(groups!=null)action.run();});return button;
    }
    /**
     * 2 つ目の消去を確かめてから、LanGroups に頼む。2 つ目の画面の「消去」も同じ確かめを使う。
     * <p>
     * Confirms erasing the second group, then asks LanGroups. The second screen's "erase" uses the same confirmation.
     */
    void confirmRemove(){
        new AlertDialog.Builder(context).setTitle(REMOVE_TITLE).setMessage(REMOVE_MESSAGE)
                .setNegativeButton("戻る",null).setPositiveButton("消去",(dialog,which)->{if(groups!=null)groups.remove(1);}).show();
    }
    /**
     * 端末の LanGroups に結ぶ。
     * <p>
     * Attaches to the device's LanGroups.
     * @param value 端末の LanGroups。The device's LanGroups.
     */
    void attach(LanGroups value){groups=value;refresh();}
    /**
     * LanGroups の今の値から、画面とボタンを作り直す。
     * <p>
     * Rebuilds the screens and buttons from LanGroups' current values.
     */
    void refresh(){
        if(groups==null)return;
        view.refresh(groups);
        GroupView.Choices choices=view.choices();
        String text=choices.notice;
        notice.setText(text==null?"":text);notice.setVisibility(text==null?View.GONE:View.VISIBLE);
        first.setEnabled(choices.selected!=0);
        second.setVisibility(choices.second?View.VISIBLE:View.GONE);second.setEnabled(choices.second&&choices.selected!=1);
        add.setVisibility(choices.second?View.GONE:View.VISIBLE);add.setEnabled(choices.add);
        remove.setEnabled(choices.remove);
    }
}
