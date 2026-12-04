// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;

/**
 * グループの保存の枠。枠の番号から、保存のディレクトリと Keystore の別名を 1 か所で導く（04 §8.4）。
 * 1 つ目（番号 0）は、複数のグループより前の保存先と別名のままにする。組は外から自由に作れない。
 * <p>
 * A storage slot of a group. Derives the storage directory and the Keystore alias from the slot number in one place (04 §8.4).
 * The first slot (number 0) keeps the directory and alias used before multiple groups. A pair cannot be built freely from outside.
 */
final class GroupSlot {
    /**
     * 同時に動かせるグループの数。後で上げられる。
     * <p>
     * The number of groups that can run at once. It can be raised later.
     */
    static final int MAX_GROUPS=2;
    static final String FIRST_DIRECTORY="distributak";
    static final String FIRST_ALIAS="io.github.hidemas_suzuki_aka_ziek.distributak.wrap.v1";
    private static final String OTHER_DIRECTORY="distributak-slot";
    final int index;
    final File directory;
    final String alias;
    private GroupSlot(int index,File directory,String alias){this.index=index;this.directory=directory;this.alias=alias;}

    /**
     * 根（no_backup のディレクトリ）と番号から枠を作る。
     * <p>
     * Builds a slot from the root (the no_backup directory) and a number.
     * @param root no_backup のディレクトリ。The no_backup directory.
     * @param index 枠の番号（0 から MAX_GROUPS − 1）。The slot number (0 to MAX_GROUPS − 1).
     * @return 枠。The slot.
     * @throws SecurityException 番号が範囲の外のとき。When the number is out of range.
     */
    static GroupSlot of(File root,int index) {
        if(root==null)throw new IllegalArgumentException("保存の根がありません");
        if(index<0||index>=MAX_GROUPS)throw new SecurityException("グループの枠の番号が違います");
        return new GroupSlot(index,new File(root,directoryName(index)),alias(index));
    }
    private static String directoryName(int index){return index==0?FIRST_DIRECTORY:OTHER_DIRECTORY+index;}
    private static String alias(int index){return index==0?FIRST_ALIAS:FIRST_ALIAS+".slot"+index;}

    /**
     * 名前が 2 つ目以降の枠のディレクトリの形なら番号を返す。上限は見ない。違えば -1。
     * <p>
     * Returns the number if the name has the form of a directory of the second or later slot. The limit is not checked. Otherwise -1.
     */
    static int otherIndex(String name) {
        if(name==null||!name.matches(OTHER_DIRECTORY+"[1-9][0-9]{0,8}"))return -1;
        return Integer.parseInt(name.substring(OTHER_DIRECTORY.length()));
    }

    /**
     * 保存先と別名の組が、その番号から導いた組と同じかを確かめる。違えば断る。
     * <p>
     * Checks that the pair of directory and alias equals the pair derived from the number. Refuses otherwise.
     * @throws SecurityException 組が違うとき。When the pair differs.
     */
    static GroupSlot verify(File root,int index,File directory,String alias) {
        GroupSlot expected=of(root,index);
        if(directory==null||!expected.directory.getAbsoluteFile().equals(directory.getAbsoluteFile())||!expected.alias.equals(alias))
            throw new SecurityException("保存先と鍵の別名の組が違います");
        return expected;
    }
}
