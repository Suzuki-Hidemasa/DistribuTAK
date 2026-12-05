// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;

/** Androidに依存しない番地・ポート・秘密を含まない試験の印。 */
final class LanSupport {
    private LanSupport() {}
    static Inet4Address selectIpv4(Collection<InetAddress> candidates) {
        Inet4Address selected=null;
        for(InetAddress candidate:candidates) {
            if(!(candidate instanceof Inet4Address) || candidate.isAnyLocalAddress() || candidate.isLoopbackAddress()
                    || candidate.isLinkLocalAddress() || candidate.isMulticastAddress()) continue;
            if(selected==null || compare(candidate.getAddress(),selected.getAddress())<0) selected=(Inet4Address)candidate;
        }
        return selected;
    }
    private static int compare(byte[] a,byte[] b) {
        for(int i=0;i<a.length;i++){int n=(a[i]&255)-(b[i]&255);if(n!=0)return n;}return 0;
    }
    static int port(Integer saved,Random random) {
        if(saved==null)return 49152+random.nextInt(16384);
        if(saved<49152 || saved>65535)throw new IllegalArgumentException("ポートの範囲が違います");
        return saved;
    }
    // 引き直しの上限。ほかの枠は 1 つなので、続けて当たることはまず無い。
    // The redraw limit. There is only one other slot, so repeated hits are practically impossible.
    private static final int PORT_DRAWS=16;
    /**
     * ほかの枠の設定に書いたポート（04 §8.4・9 章の 39 c）。暗号の包みは開かない。
     * 設定のファイルは素で読むだけで、消す・名前を変える・書くことはしない（AtomicFile で読むと、ほかのスレッドの書きかけを消しうるため）。
     * 古い AtomicFile が書くあいだ元を残す .bak があれば、先にそちらを読む。読めない枠・リンクの枠は飛ばし、決して投げない（1 つ目の初回の道からも呼ぶため）。
     * <p>
     * Ports written in the other slots' settings (04 §8.4, chapter 9 item 39 c). No encrypted envelope is opened.
     * The settings file is only read raw; nothing is deleted, renamed or written (reading through AtomicFile could delete another thread's in-progress write).
     * If the .bak an old AtomicFile keeps while writing exists, it is read first. Unreadable or linked slots are skipped and it never throws (it is also called on the first slot's first-draw path).
     * @param root 保存の根。The storage root.
     * @param own 自分の枠の番号（数えない）。The own slot number (not counted).
     * @return ほかの枠のポート。Ports of the other slots.
     */
    static Set<Integer> otherPorts(java.io.File root,int own) {
        Set<Integer> ports=new HashSet<>();
        for(int index=0;index<GroupSlot.MAX_GROUPS;index++) {
            if(index==own)continue;
            try {
                java.io.File base=new java.io.File(GroupSlot.of(root,index).checked().directory,"settings.bin");
                for(java.io.File file:new java.io.File[]{new java.io.File(base+".bak"),base}) {
                    Integer port=settingsPort(file);
                    if(port!=null){ports.add(port);break;}
                }
            }catch(RuntimeException ignored) {
                // リンクの枠は読まない。ぶつかっても、あとから開く側の待ち受けが失敗するだけ。
                // A linked slot is not read. A clash only makes the later listener fail.
            }
        }
        return ports;
    }
    private static Integer settingsPort(java.io.File file) {
        if(!GroupSlot.plain(file)||!file.isFile()||file.length()>StateSettings.MAX_BYTES)return null;
        byte[] buffer=new byte[StateSettings.MAX_BYTES+1],config=null;
        try(java.io.InputStream in=new java.io.FileInputStream(file)) {
            int length=0;
            for(int read;length<buffer.length&&(read=in.read(buffer,length,buffer.length-length))>0;)length+=read;
            if(length>StateSettings.MAX_BYTES)return null;
            config=Arrays.copyOf(buffer,length);
            return StateSettings.decode(config).port;
        }catch(java.io.IOException|RuntimeException e) {
            return null;
        }finally{Crypto.wipe(buffer);if(config!=null)Crypto.wipe(config);}
    }
    /**
     * ポートを引く。ほかのグループの枠が使う値に当たったら引き直す（04 §8.4・9 章の決定 c）。
     * <p>
     * Draws a port. If it hits a value used by another group's slot, it is drawn again (04 §8.4, chapter 9 decision c).
     * @param random 乱数。The random source.
     * @param taken ほかの枠のポート。Ports of the other slots.
     * @return 引いたポート。The drawn port.
     * @throws IllegalStateException 上限まで引いても当たり続けたとき。When every draw up to the limit hits.
     */
    static int port(Random random,Set<Integer> taken) {
        for(int draw=0;draw<PORT_DRAWS;draw++) {
            int port=port(null,random);
            if(!taken.contains(port))return port;
        }
        throw new IllegalStateException("ほかのグループと違うポートを選べません");
    }
    static byte[] testData(){return "DT-LAN-TEST\u0001".getBytes(StandardCharsets.US_ASCII);}
    static boolean isTestData(byte[] bytes){return Crypto.equal(testData(),bytes);}
    static String receipt(long count){return "LAN_TEST_RX count="+count;}
}
