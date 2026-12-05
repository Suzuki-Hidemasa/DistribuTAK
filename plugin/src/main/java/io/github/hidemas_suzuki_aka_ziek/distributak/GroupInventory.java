// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * どのグループの枠を持つかの目録（04 §8.4）。中身は枠の番号だけで、グループの ID や鍵は入れない。
 * 1 つ目の枠はいつも持つ。目録のファイルが無ければ、1 つ目だけを持つと読む。
 * 足すときは「目録に書く → ディレクトリと設定を作る（鍵は最初に包むときに作る）」、外すときは「消去を終える → ディレクトリを消す → 目録から外す」の順にする。
 * 枠のディレクトリと、その中のシンボリックリンクはたどらない。
 * <p>
 * The inventory of which group slots are held (04 §8.4). It holds only slot numbers, never group IDs or keys.
 * The first slot is always held. Without the inventory file, only the first slot is read as held.
 * Adding goes "write the inventory, then create the directory and settings (the key is created when first wrapping)"; removing goes "finish the erase, delete the directory, then drop it from the inventory".
 * Symbolic links as or in a slot directory are not followed.
 */
final class GroupInventory {
    static final String FILE="distributak-groups.bin";
    private static final int MAGIC=0x44544749;
    private static final byte VERSION=1;
    private static final int BYTES=9;
    /**
     * 目録のファイルを原子的に読み書きする口。
     * <p>
     * Reads and writes the inventory file atomically.
     */
    interface Blob {
        boolean exists();
        byte[] read()throws Exception;
        void write(byte[] bytes)throws Exception;
    }
    /**
     * 目録が壊れている・目録に無い枠があるときだけに投げる（9 章の 38）。LanGroups は、これだけを「読めません。消去して作り直してください」にする。
     * <p>
     * Thrown only when the inventory is broken or a slot is missing from it (chapter 9 item 38). LanGroups maps only this to "unreadable; erase and recreate".
     */
    static final class Unreadable extends SecurityException {Unreadable(String fixed){super(fixed);}}
    /**
     * 何度消去を押しても消せない保存（リンクの枠・上限の外の枠）のときに投げる。
     * <p>
     * Thrown for storage that erasing can never remove however often it is pressed (a linked slot or a slot beyond the limit).
     */
    static final class Refused extends SecurityException {Refused(String fixed){super(fixed);}}
    private final File root;
    private final Blob blob;
    GroupInventory(File root,Blob blob){this.root=root;this.blob=blob;}

    static byte[] encode(Set<Integer> slots) {
        int mask=0;
        for(int index:slots) {
            if(index<0||index>=GroupSlot.MAX_GROUPS)throw new SecurityException("グループの枠の番号が違います");
            mask|=1<<index;
        }
        if((mask&1)==0)throw new SecurityException("1 つ目の枠がありません");
        return ByteBuffer.allocate(BYTES).putInt(MAGIC).put(VERSION).putInt(mask).array();
    }
    static Set<Integer> decode(byte[] bytes) {
        if(bytes==null||bytes.length!=BYTES)throw new Unreadable("目録の長さが違います");
        var in=ByteBuffer.wrap(bytes);
        if(in.getInt()!=MAGIC||in.get()!=VERSION)throw new Unreadable("目録の版が違います");
        int mask=in.getInt();
        // 1 つ目が無い目録と、上限の外の枠がある目録は断る（消さずに止める）。
        // Refuse an inventory without the first slot or with a slot beyond the limit (stop without deleting).
        if((mask&1)==0||(mask>>>GroupSlot.MAX_GROUPS)!=0)throw new Unreadable("目録の枠が違います");
        Set<Integer> result=new TreeSet<>();
        for(int index=0;index<GroupSlot.MAX_GROUPS;index++)if((mask&(1<<index))!=0)result.add(index);
        return Collections.unmodifiableSet(result);
    }

    /**
     * 持っている枠の番号。読めない・壊れた目録は「無い」と読まずに断る。
     * <p>
     * The numbers of the held slots. A broken or unreadable inventory is refused, not read as absent.
     */
    Set<Integer> slots()throws Exception {
        if(!blob.exists())return Set.of(0);
        return decode(blob.read());
    }

    /**
     * 枠の保存を開いてよいかを確かめる。1 つ目は目録を読まずに通す。目録が壊れていても 1 つ目は開ける。
     * <p>
     * Checks whether a slot's store may be opened. The first slot passes without reading the inventory, so it opens even when the inventory is broken.
     * @param slot 開く枠。The slot to open.
     * @throws SecurityException 2 つ目以降が目録に無いとき・目録が壊れているとき。When a second or later slot is not listed, or the inventory is broken.
     */
    void admit(GroupSlot slot)throws Exception {
        if(slot.index==0)return;
        if(!slots().contains(slot.index))throw new SecurityException("目録に無い枠です");
    }

    /**
     * 枠を開く口。
     * <p>
     * Opens a slot.
     */
    interface Opener<T> { T open(GroupSlot slot)throws Exception; }

    /**
     * 空いている枠を目録に書いてから開く。開くのに失敗したら、その枠を外す順で消して目録から外す。
     * 外すのにも失敗したら目録に残るが、使える保存が無いので次の起動の立ち直り（recover）で外れる。
     * <p>
     * Writes a free slot to the inventory, then opens it. If opening fails, the slot is removed in the removal order and dropped from the inventory.
     * If that removal also fails, the slot stays listed, but it has no usable save, so recovery at the next start (recover) removes it.
     * @param opener 枠を開く口。Opens the slot.
     * @return 開いたもの。What was opened.
     */
    <T> T add(Opener<T> opener,GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete)throws Exception {
        GroupSlot slot=reserve();
        try{return opener.open(slot);}
        catch(Exception failure) {
            try{discard(slot,markers,keys,atomicDelete,()->{},()->{});}
            catch(Exception cleanup){failure.addSuppressed(cleanup);}
            throw failure;
        }
    }

    /**
     * 空いている枠を目録に書いてから返す。ディレクトリと鍵は、このあとで呼ぶ側が作る。
     * <p>
     * Writes a free slot to the inventory, then returns it. The caller creates the directory and key afterwards.
     * @throws SecurityException 上限のとき・目録に無いディレクトリがあるとき。At the limit, or when a directory missing from the inventory exists.
     */
    GroupSlot reserve()throws Exception {
        Set<Integer> listed=new TreeSet<>(slots());
        refuseUnknown(listed);
        for(int index=1;index<GroupSlot.MAX_GROUPS;index++) {
            if(listed.contains(index))continue;
            listed.add(index);
            blob.write(encode(listed));
            return GroupSlot.of(root,index);
        }
        throw new SecurityException("同時に持てるグループの数を超えます");
    }

    /**
     * 2 つ目以降の枠を、そのディレクトリと別名だけ消して目録から外す。1 つ目は今の消去（消去済みの印を残す）を使う。
     * <p>
     * Removes a second or later slot by deleting only its directory and alias, then drops it from the inventory. The first slot uses the current erase (which keeps the erased marker).
     */
    void remove(int index,GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete,Runnable stop,Runnable wipe)throws Exception {
        if(index==0)throw new SecurityException("1 つ目の枠は外せません");
        if(!slots().contains(index))throw new SecurityException("目録に無い枠です");
        discard(GroupSlot.of(root,index),markers,keys,atomicDelete,stop,wipe);
    }

    /**
     * 起動のときの立ち直り。2 つ目以降の枠で、残った印から立ち直り、使える保存が無い枠は消して目録から外す。
     * 目録に無い枠のディレクトリ・リンクの枠があれば、消さずに断る。1 つ目は AndroidStateStore が今のとおり立ち直る。
     * 呼んでよいのは、起動のとき、2 つ目以降の保存を開く前に、作業スレッドでだけ（04 §8.4）。開いている枠の保存を消してしまうので、ほかの時期には呼ばない。
     * 断っても 1 つ目は開ける（1 つ目は目録を読まない。admit）。
     * <p>
     * Recovery at start. For the second and later slots, recovers from leftover markers and removes slots without a usable save from the inventory.
     * If a slot directory missing from the inventory or a linked slot exists, refuses without deleting. The first slot recovers in AndroidStateStore as today.
     * Call it only at start, before opening any second or later store, on the worker thread (04 §8.4). Do not call it at other times, because it would delete the store of an open slot.
     * Even when it refuses, the first slot opens (the first slot does not read the inventory; admit).
     */
    void recover(GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete)throws Exception {
        Set<Integer> listed=slots();
        refuseUnknown(listed);
        for(int index:listed) {
            if(index==0)continue;
            GroupSlot slot=GroupSlot.of(root,index).checked();
            if(slot.directory.exists())GroupFiles.resume(slot,markers,keys,atomicDelete);
            if(!GroupFiles.usable(slot,markers))discard(slot,markers,keys,atomicDelete,()->{},()->{});
        }
    }

    /**
     * 目録が壊れているときや目録に無い枠があるときに、利用者が 2 つ目の消去を押したときだけ呼ぶ（9 章の 38）。
     * 目録を読まずに、2 つ目以降の枠をすべて外す順で消し、目録を 1 つ目だけに書き直す。1 つ目のファイル・鍵には触れない。
     * リンクの枠と上限の外の枠があれば、何も消さずに断る。途中で止まったら、もう一度呼べば消し終える。
     * 呼ぶのは、2 つ目以降の制御が動いていないとき（LanGroups が開かなかったとき）だけ。
     * <p>
     * Called only when the user presses erase for the second group while the inventory is broken or a slot is missing from it (chapter 9 item 38).
     * Without reading the inventory, it removes every second or later slot in the removal order and rewrites the inventory to the first slot only. The first slot's files and key are not touched.
     * If a linked slot or a slot beyond the limit exists, it refuses without deleting anything. If stopped midway, calling it again finishes.
     * Call it only while no second or later controller is running (when LanGroups did not open them).
     * @throws SecurityException リンクの枠・上限の外の枠があるとき。When a linked slot or a slot beyond the limit exists.
     */
    void reset(GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete)throws Exception {
        File[] entries=root.listFiles();
        if(entries==null)throw new IOException("保存の根を調べられません");
        // 上限の外の枠（新しい版の名残など）は、扱い方が決まっていないので消さずに断る。
        // A slot beyond the limit (such as one left by a newer version) is refused without deleting, because its handling is not decided.
        for(File entry:entries){if(GroupSlot.otherIndex(entry.getName())>=GroupSlot.MAX_GROUPS)throw new Refused("上限の外のグループの保存があります");}
        // 先にすべての枠のリンクを確かめてから消し始める。
        // Check every slot for links before starting to delete.
        for(int index=1;index<GroupSlot.MAX_GROUPS;index++)refuseLink(GroupSlot.of(root,index).directory);
        for(int index=1;index<GroupSlot.MAX_GROUPS;index++)removeFiles(GroupSlot.of(root,index),markers,keys,atomicDelete,()->{},()->{});
        blob.write(encode(Set.of(0)));
    }

    private void refuseUnknown(Set<Integer> listed)throws IOException {
        File[] entries=root.listFiles();
        if(entries==null)throw new IOException("保存の根を調べられません");
        for(File entry:entries) {
            int index=GroupSlot.otherIndex(entry.getName());
            if(index>0&&!listed.contains(index))throw new Unreadable("目録に無いグループの保存があります");
        }
    }

    private void discard(GroupSlot slot,GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete,Runnable stop,Runnable wipe)throws Exception {
        removeFiles(slot,markers,keys,atomicDelete,stop,wipe);
        Set<Integer> listed=new TreeSet<>(slots());
        listed.remove(slot.index);
        blob.write(encode(listed));
    }

    private static void removeFiles(GroupSlot slot,GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete,Runnable stop,Runnable wipe)throws Exception {
        // リンクの枠は、ほかの枠を消しうるので、何も消さずに断る。
        // A linked slot may delete another slot, so refuse without deleting anything.
        refuseLink(slot.directory);
        if(slot.directory.exists()) {
            // 止める → 鍵 → 記録の順は 1 つ目の消去と同じ。止まったら次の起動で続ける。
            // The order stop, key, records is the same as the first slot's erase. If stopped, the next start continues.
            StoreRecovery.erase(GroupFiles.target(slot,markers,keys,atomicDelete,stop,wipe,false));
            removeTree(slot.directory);
        }else {
            keys.delete(slot.alias);
            // 行き先の無いリンクが残っていれば、リンク自体だけを消す（無ければ何もしない）。
            // If a dangling link remains, delete only the link itself (nothing happens otherwise).
            slot.directory.delete();
        }
    }

    private static void refuseLink(File directory) {
        // リンクの枠は、ほかの枠を消しうるので何も消さずに断る。消去を押し直しても変わらない。
        // A linked slot may delete another slot, so refuse without deleting. Pressing erase again does not change it.
        if(!GroupSlot.plain(directory))throw new Refused("グループの保存先がリンクです");
    }

    private static void removeTree(File directory)throws IOException {
        // 枠のディレクトリの中だけを消す。下のディレクトリ（sync-cache など）は 1 段ずつ降りる。
        // Deletes only inside the slot directory. Subdirectories (such as sync-cache) are descended one level at a time.
        refuseLink(directory);
        File[] entries=directory.listFiles();
        if(entries==null){if(directory.exists())throw new IOException("枠を消せません");return;}
        for(File entry:entries) {
            // リンクはたどらず、リンク自体だけを消す（行き先が 1 つ目の枠でも巻き込まない）。
            // A link is not followed; only the link itself is deleted (even if it points at the first slot).
            if(!GroupSlot.plain(entry)){if(!entry.delete())throw new IOException("枠を消せません");}
            else if(entry.isDirectory())removeTree(entry);
            else if(!entry.delete()&&entry.exists())throw new IOException("枠を消せません");
        }
        if(!directory.delete()&&directory.exists())throw new IOException("枠を消せません");
    }
}
