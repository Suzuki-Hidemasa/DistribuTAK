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
 * 足すときは「目録に書く → ディレクトリと鍵を作る」、外すときは「消去を終える → ディレクトリを消す → 目録から外す」の順にする。
 * <p>
 * The inventory of which group slots are held (04 §8.4). It holds only slot numbers, never group IDs or keys.
 * The first slot is always held. Without the inventory file, only the first slot is read as held.
 * Adding goes "write the inventory, then create the directory and key"; removing goes "finish the erase, delete the directory, then drop it from the inventory".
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
        if(bytes==null||bytes.length!=BYTES)throw new SecurityException("目録の長さが違います");
        var in=ByteBuffer.wrap(bytes);
        if(in.getInt()!=MAGIC||in.get()!=VERSION)throw new SecurityException("目録の版が違います");
        int mask=in.getInt();
        // 1 つ目が無い目録と、上限の外の枠がある目録は断る（消さずに止める）。
        // Refuse an inventory without the first slot or with a slot beyond the limit (stop without deleting).
        if((mask&1)==0||(mask>>>GroupSlot.MAX_GROUPS)!=0)throw new SecurityException("目録の枠が違います");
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
     * 目録に無い枠のディレクトリがあれば、消さずに断る。1 つ目は AndroidStateStore が今のとおり立ち直る。
     * <p>
     * Recovery at start. For the second and later slots, recovers from leftover markers and removes slots without a usable save from the inventory.
     * If a slot directory missing from the inventory exists, refuses without deleting. The first slot recovers in AndroidStateStore as today.
     */
    void recover(GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete)throws Exception {
        Set<Integer> listed=slots();
        refuseUnknown(listed);
        for(int index:listed) {
            if(index==0)continue;
            GroupSlot slot=GroupSlot.of(root,index);
            if(slot.directory.exists())GroupFiles.resume(slot,markers,keys,atomicDelete);
            if(!GroupFiles.usable(slot,markers))discard(slot,markers,keys,atomicDelete,()->{},()->{});
        }
    }

    private void refuseUnknown(Set<Integer> listed)throws IOException {
        File[] entries=root.listFiles();
        if(entries==null)throw new IOException("保存の根を調べられません");
        for(File entry:entries) {
            int index=GroupSlot.otherIndex(entry.getName());
            if(index>0&&!listed.contains(index))throw new SecurityException("目録に無いグループの保存があります");
        }
    }

    private void discard(GroupSlot slot,GroupFiles.Markers markers,GroupFiles.Keys keys,StoreFiles.Delete atomicDelete,Runnable stop,Runnable wipe)throws Exception {
        if(slot.directory.exists()) {
            // 止める → 鍵 → 記録の順は 1 つ目の消去と同じ。止まったら次の起動で続ける。
            // The order stop, key, records is the same as the first slot's erase. If stopped, the next start continues.
            StoreRecovery.erase(GroupFiles.target(slot,markers,keys,atomicDelete,stop,wipe,false));
            removeTree(slot.directory);
        }else keys.delete(slot.alias);
        Set<Integer> listed=new TreeSet<>(slots());
        listed.remove(slot.index);
        blob.write(encode(listed));
    }

    private static void removeTree(File directory)throws IOException {
        // 枠のディレクトリの中だけを消す。下のディレクトリ（sync-cache など）は 1 段ずつ降りる。
        // Deletes only inside the slot directory. Subdirectories (such as sync-cache) are descended one level at a time.
        File[] entries=directory.listFiles();
        if(entries==null){if(directory.exists())throw new IOException("枠を消せません");return;}
        for(File entry:entries) {
            if(entry.isDirectory())removeTree(entry);
            else if(!entry.delete()&&entry.exists())throw new IOException("枠を消せません");
        }
        if(!directory.delete()&&directory.exists())throw new IOException("枠を消せません");
    }
}
