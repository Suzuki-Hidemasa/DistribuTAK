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
