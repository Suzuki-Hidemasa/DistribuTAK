// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.util.Objects;

/**
 * 1 つの LanController が使う保存の口を、1 つのグループの枠に結ぶ（04 §8.4）。
 * 開くのはその枠だけ。消去は 1 つ目の枠だけを今のとおりに行う。2 つ目からの枠の消去（枠ごと外す。9 章の 35）は、
 * LanGroups.remove がその制御を止めたあとで行うので、ここでは断る。Android に依らないので PC で試す。
 * <p>
 * Binds the store interface used by one LanController to one group slot (04 §8.4).
 * Only that slot is opened. Erasing is done as today only for the first slot. Erasing a second or later slot (removing the whole slot, chapter 9 item 35)
 * is done by LanGroups.remove after stopping that controller, so it is refused here. It does not depend on Android, so it is tested on a PC.
 */
final class GroupStores implements LanRuntime.Stores {
    /**
     * 枠の保存を開く口。
     * <p>
     * Opens the store of a slot.
     */
    interface Opener { LanRuntime.Storage open(GroupSlot slot)throws Exception; }
    /**
     * 1 つ目の枠を今のとおり消去し（消去済みの印を残す）、開き直した保存を返す口。
     * <p>
     * Erases the first slot as today (keeping the erased marker) and returns the reopened store.
     */
    interface FirstEraser { LanRuntime.Storage erase(GroupSlot slot,Runnable stop,Runnable wipe)throws Exception; }

    /**
     * 2 つ目からの枠で、制御が自分で消去しようとしたときに投げる（帯の消去で外す。04 §8.4）。
     * <p>
     * Thrown when a controller of a second or later slot tries to erase by itself (it is removed with the strip's erase; 04 §8.4).
     */
    static final class SlotEraseRefused extends UnsupportedOperationException {
        private static final long serialVersionUID=1L;
        SlotEraseRefused(){super("2 つ目からのグループは、帯の消去で外します");}
    }

    final GroupSlot slot;
    private final Opener opener;
    private final FirstEraser eraser;

    /**
     * 枠と口から作る。
     * <p>
     * Builds from a slot and the handlers.
     * @param slot 結ぶ枠。The slot to bind.
     * @param opener 枠の保存を開く口。Opens the store of a slot.
     * @param eraser 1 つ目の枠を消去する口。Erases the first slot.
     */
    GroupStores(GroupSlot slot,Opener opener,FirstEraser eraser) {
        this.slot=Objects.requireNonNull(slot);this.opener=Objects.requireNonNull(opener);this.eraser=Objects.requireNonNull(eraser);
    }

    @Override public LanRuntime.Storage open()throws Exception {return opener.open(slot);}

    /**
     * 1 つ目の枠なら今のとおり消去する。2 つ目からの枠では何もせずに断る（1 つ目を巻き込まない）。
     * <p>
     * Erases as today for the first slot. For a second or later slot it refuses without doing anything (the first slot is not affected).
     * @throws UnsupportedOperationException 2 つ目からの枠のとき。For a second or later slot.
     */
    @Override public LanRuntime.Storage erase(Runnable stop,Runnable wipe)throws Exception {
        if(slot.index!=0){throw new SlotEraseRefused();}
        return eraser.erase(slot,stop,wipe);
    }
}
