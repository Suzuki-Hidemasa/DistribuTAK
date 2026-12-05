// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

/**
 * グループごとの「位置を送る／送らない」の選択を、枠のディレクトリの小さいファイル（position.bin）に保存する形式（04 §8.4・9 章の 43）。
 * 版 6 の state と settings の形式は変えない。中身は秘密でないので暗号化しない（鍵も新しい暗号も使わない）。
 * 形式は 6 バイト: 印「DTPS」（4 バイト）・版（1 バイト。今は 1）・値（1 バイト。1 は送る、0 は送らない）。
 * ファイルが無いときは「送る」。壊れている・版が違う・読めないときは「送らない」とし、固定文で選び直しを頼む（安全側。送らないと選んだ人の位置を黙って送らない）。
 * 消去（StoreFiles.deleteRecords）と 2 つ目の枠を外すときに、ほかの記録と一緒に消える。Android に依らないので PC で試す。
 * <p>
 * The format that saves each group's "send / do not send the position" choice in a small file (position.bin) in the slot directory (04 §8.4, chapter 9 item 43).
 * The version 6 state and settings formats are unchanged. The content is not secret, so it is not encrypted (no key and no new cryptography).
 * The format is 6 bytes: the mark "DTPS" (4 bytes), the version (1 byte; 1 for now) and the value (1 byte; 1 sends, 0 does not).
 * A missing file means "send". A damaged file, a different version or a read failure means "do not send" with a fixed text asking to choose again (the safe side: the position of someone who chose not to send is never sent silently).
 * It is deleted with the other records by erasing (StoreFiles.deleteRecords) and by removing a second slot. It does not depend on Android, so it is tested on a PC.
 */
final class PositionChoice {
    static final String FILE="position.bin";
    static final String UNREADABLE="位置を送るかどうかの設定を読めません。送らないにしています。選び直してください";
    // 読むときの上限（形式より大きいファイルは壊れているとみなす）。
    // The read limit (a file larger than the format counts as damaged).
    static final int MAX_BYTES=16;
    private static final byte[] MAGIC={'D','T','P','S'};
    private static final byte VERSION=1;
    private static final int BYTES=6;
    private PositionChoice(){}

    /**
     * 読んだ結果。
     * <p>
     * The result of reading.
     */
    enum Reading {
        /** 送る（ファイルが無いときも）。Send (also when the file is missing). */
        SEND,
        /** 送らない。Do not send. */
        QUIET,
        /** 読めない（送らないとして扱う）。Unreadable (treated as do not send). */
        UNREADABLE;
        /**
         * 位置を送るか。
         * <p>
         * Whether the position is sent.
         * @return 送るなら true。True to send.
         */
        boolean sends(){return this==SEND;}
    }

    /**
     * 保存の口（製品は AndroidStateStore の AtomicFile）。
     * <p>
     * The storage interface (AtomicFile in AndroidStateStore in the product).
     */
    interface Blob {
        boolean exists();
        byte[] read()throws Exception;
        void write(byte[] bytes)throws Exception;
    }

    /**
     * 選択を 6 バイトにする。
     * <p>
     * Encodes the choice into 6 bytes.
     * @param send 送るなら true。True to send.
     * @return 保存する中身。The bytes to save.
     */
    static byte[] encode(boolean send){
        byte[] bytes=new byte[BYTES];
        System.arraycopy(MAGIC,0,bytes,0,MAGIC.length);
        bytes[4]=VERSION;bytes[5]=(byte)(send?1:0);
        return bytes;
    }
    /**
     * 中身を読む。形式に合わないときは UNREADABLE。
     * <p>
     * Decodes the bytes. Anything that does not match the format is UNREADABLE.
     * @param bytes 保存した中身。The saved bytes.
     * @return 読んだ結果。The result.
     */
    static Reading decode(byte[] bytes){
        if(bytes==null||bytes.length!=BYTES){return Reading.UNREADABLE;}
        for(int i=0;i<MAGIC.length;i++){if(bytes[i]!=MAGIC[i]){return Reading.UNREADABLE;}}
        if(bytes[4]!=VERSION){return Reading.UNREADABLE;}
        return bytes[5]==1?Reading.SEND:bytes[5]==0?Reading.QUIET:Reading.UNREADABLE;
    }
    /**
     * 保存から読む。無ければ SEND、読み出しに失敗したら UNREADABLE。
     * <p>
     * Reads from storage. SEND when missing, UNREADABLE when reading fails.
     * @param blob 保存の口。The storage.
     * @return 読んだ結果。The result.
     */
    static Reading load(Blob blob){
        try{
            if(!blob.exists()){return Reading.SEND;}
            return decode(blob.read());
        }catch(Exception|LinkageError e){return Reading.UNREADABLE;}
    }
    /**
     * 保存に書く。
     * <p>
     * Writes to storage.
     * @param blob 保存の口。The storage.
     * @param send 送るなら true。True to send.
     */
    static void save(Blob blob,boolean send)throws Exception{blob.write(encode(send));}
}
