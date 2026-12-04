// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;

/**
 * 1 つの枠の消去と初回の立ち直りの手順。消すのはその枠のディレクトリと別名だけ（04 §8.2・§8.4）。
 * Android の AtomicFile と Keystore は口で差し替え、PC でも同じ手順を試す。
 * <p>
 * The erase and first-creation recovery steps of one slot. Only that slot's directory and alias are removed (04 §8.2, §8.4).
 * Android's AtomicFile and Keystore are swapped through interfaces so that the same steps are tested on a PC.
 */
final class GroupFiles {
    private GroupFiles(){}
    /**
     * 印のファイル（AtomicFile の形）。
     * <p>
     * Marker files (in AtomicFile form).
     */
    interface Markers {
        boolean exists(File base);
        void mark(File base)throws Exception;
        void delete(File base)throws Exception;
    }
    /**
     * Keystore の鍵を別名で消す口。
     * <p>
     * Deletes a Keystore key by alias.
     */
    interface Keys { void delete(String alias)throws Exception; }

    /**
     * 枠の消去（initial が false）か初回の立ち直り（true）の対象を作る。
     * <p>
     * Builds the target for erasing a slot (initial is false) or recovering a first creation (true).
     */
    static StoreRecovery.EraseTarget target(GroupSlot slot,Markers markers,Keys keys,StoreFiles.Delete atomicDelete,
            Runnable stop,Runnable wipe,boolean initial) {
        File directory=slot.directory;
        File pending=new File(directory,initial?"initial.pending":"erase.pending");
        return new StoreRecovery.EraseTarget(){
            public boolean pending(){return markers.exists(pending);}
            public void markPending()throws Exception{markers.mark(pending);}
            public void stop(){stop.run();}
            // 別名は枠から導いたものだけを消す。
            // Deletes only the alias derived from the slot.
            public void deleteKey()throws Exception{keys.delete(slot.alias);}
            public void deleteRecords()throws Exception{StoreFiles.deleteRecords(directory,atomicDelete);}
            public void markComplete()throws Exception{if(!initial)markers.mark(new File(directory,"erased.bin"));}
            public void wipeMemory(){wipe.run();}
            public void clearPending()throws Exception{markers.delete(pending);}
        };
    }

    /**
     * 起動のときに、枠に残った消去か初回の印から立ち直る。両方あれば消去を優先する。
     * <p>
     * At start, recovers from an erase or first-creation marker left in the slot. Erase wins when both remain.
     */
    static void resume(GroupSlot slot,Markers markers,Keys keys,StoreFiles.Delete atomicDelete)throws Exception {
        StoreRecovery.resume(target(slot,markers,keys,atomicDelete,()->{},()->{},false),
                target(slot,markers,keys,atomicDelete,()->{},()->{},true));
    }

    /**
     * 枠に使える保存があるか（state があり、消去済みでない）。
     * <p>
     * Whether the slot holds a usable save (state exists and it is not erased).
     */
    static boolean usable(GroupSlot slot,Markers markers) {
        return markers.exists(new File(slot.directory,"state.bin"))&&!markers.exists(new File(slot.directory,"erased.bin"));
    }
}
