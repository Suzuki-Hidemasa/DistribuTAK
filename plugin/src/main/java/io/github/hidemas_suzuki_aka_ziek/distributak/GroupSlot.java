// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.File;
import java.io.IOException;

/**
 * グループの保存の枠。枠の番号から、保存のディレクトリと Keystore の別名を 1 か所で導く（04 §8.4）。
 * 1 つ目（番号 0）は、複数のグループより前の保存先と別名のままにする。組は外から自由に作れない。
 * <p>
 * A storage slot of a group. Derives the storage directory and the Keystore alias from the slot number in one place (04 §8.4).
 * The first slot (number 0) keeps the directory and alias used before multiple groups. A pair cannot be built freely from outside.
 */
final class GroupSlot {
    /**
     * 同時に動かせるグループの数。後で 31 まで上げられる（目録は mask>>>MAX_GROUPS で確かめるため）。
     * <p>
     * The number of groups that can run at once. It can be raised later up to 31 (because the inventory is checked with mask>>>MAX_GROUPS).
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
     * 保存先と別名の組が、その番号から導いた組と同じかを確かめる。違えば断る。ディレクトリがシンボリックリンクのときも断る。
     * <p>
     * Checks that the pair of directory and alias equals the pair derived from the number. Refuses otherwise. Also refuses when the directory is a symbolic link.
     * @throws SecurityException 組が違うとき・リンクのとき。When the pair differs or it is a link.
     */
    static GroupSlot verify(File root,int index,File directory,String alias) {
        GroupSlot expected=of(root,index);
        if(directory==null||!expected.directory.getAbsoluteFile().equals(directory.getAbsoluteFile())||!expected.alias.equals(alias))
            throw new SecurityException("保存先と鍵の別名の組が違います");
        return expected.checked();
    }

    /**
     * 枠のディレクトリがシンボリックリンクでないことを確かめる。リンクなら、ほかの枠を指しうるので断る（04 §8.4）。
     * まだ無いディレクトリは通す。根そのもの（no_backup）のリンクは Android が置くので問わない。
     * <p>
     * Checks that the slot directory is not a symbolic link. A link is refused because it may point at another slot (04 §8.4).
     * A directory that does not exist yet passes. A link in the root itself (no_backup) is placed by Android, so it is not checked.
     * @return この枠。This slot.
     * @throws SecurityException リンクのとき・確かめられないとき。When it is a link or cannot be checked.
     */
    GroupSlot checked() {
        if(!plain(directory))throw new SecurityException("グループの保存先がリンクです");
        return this;
    }

    /**
     * 最後の段がシンボリックリンクでないか（ColdFileStore と同じ正規パスの比べ方）。java.nio.file は minSdk 23 で使えないので使わない。
     * <p>
     * Whether the last path element is not a symbolic link (the same canonical-path comparison as ColdFileStore). java.nio.file is not used because it is unavailable at minSdk 23.
     * @param file 調べるファイル。The file to check.
     * @return リンクでなければ true。True when it is not a link.
     * @throws SecurityException 正規パスを求められないとき。When the canonical path cannot be computed.
     */
    static boolean plain(File file) {
        try {
            File absolute=file.getAbsoluteFile(),parent=absolute.getParentFile();
            if(parent==null)return true;
            return absolute.getCanonicalFile().equals(new File(parent.getCanonicalFile(),absolute.getName()));
        }catch(IOException e){throw new SecurityException("保存先を確かめられません");}
    }
}
