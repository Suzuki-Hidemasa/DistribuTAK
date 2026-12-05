// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.net.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class LanSupportTest {
    @Test public void onlyUsableWifiIpv4IsSelectedInNetworkOrder() throws Exception {
        var good=InetAddress.getByName("192.168.20.2");
        assertEquals(good,LanSupport.selectIpv4(Arrays.asList(InetAddress.getByName("::1"),InetAddress.getByName("fe80::1"),
                InetAddress.getByName("2001:db8::1"),InetAddress.getByName("127.0.0.1"),InetAddress.getByName("169.254.1.1"),
                InetAddress.getByName("0.0.0.0"),InetAddress.getByName("224.0.0.1"),InetAddress.getByName("192.168.20.3"),good)));
        assertNull(LanSupport.selectIpv4(Arrays.asList(InetAddress.getByName("::1"),InetAddress.getByName("169.254.1.1"))));
        assertNull(LanSupport.selectIpv4(Collections.emptyList()));
    }
    @Test public void portsStayInRangeAndSavedValueWins() {
        assertEquals(49152,LanSupport.port(null,new Random(){@Override public int nextInt(int bound){return 0;}}));
        assertEquals(65535,LanSupport.port(null,new Random(){@Override public int nextInt(int bound){return bound-1;}}));
        assertEquals(54321,LanSupport.port(54321,new Random(){@Override public int nextInt(int b){throw new AssertionError();}}));
        for(int n:new int[]{0,49151,65536}) assertThrows(IllegalArgumentException.class,()->LanSupport.port(n,new Random()));
    }
    @Test public void portDrawnAgainWhenItEqualsAnotherGroupsPort() {
        // 2 つ目のグループのポートが、たまたまほかの枠と同じ値になったら引き直す（04 §8.4・9 章の決定 c）。
        // When the second group's port happens to equal another slot's port, it is drawn again (04 §8.4, chapter 9 decision c).
        int[] draws={0,0,7};int[] at={0};
        Random sequence=new Random(){@Override public int nextInt(int bound){return draws[at[0]++];}};
        assertEquals(49159,LanSupport.port(sequence,Set.of(49152)));
        assertEquals(3,at[0]);
        // 避ける値が無ければ 1 回で決まる。
        // Without values to avoid, one draw decides it.
        assertEquals(49152,LanSupport.port(new Random(){@Override public int nextInt(int bound){return 0;}},Set.of()));
        // 引き直しには上限があり、超えたら固定の文で断る（ほかの値を含めない）。
        // Redrawing is bounded; beyond it, it refuses with fixed text (without other values).
        IllegalStateException error=assertThrows(IllegalStateException.class,
                ()->LanSupport.port(new Random(){@Override public int nextInt(int bound){return 0;}},Set.of(49152)));
        assertFalse(error.getMessage().contains("49152"));
    }
    @Test public void testPayloadAndReceiptNeverContainInput() {
        byte[] good=LanSupport.testData();assertTrue(LanSupport.isTestData(good));
        byte[] bad=good.clone();bad[0]^=1;
        assertFalse(LanSupport.isTestData(bad));assertFalse(LanSupport.isTestData(new byte[0]));
        assertFalse(LanSupport.isTestData(Arrays.copyOf(good,good.length-1)));
        assertEquals("LAN_TEST_RX count=1",LanSupport.receipt(1));
        assertFalse(LanSupport.receipt(1).contains("DT-LAN-TEST"));
    }
    private static java.io.File settingsOf(java.io.File root,int index)throws Exception {
        var directory=GroupSlot.of(root,index).directory;
        java.nio.file.Files.createDirectories(directory.toPath());
        return new java.io.File(directory,"settings.bin");
    }
    @Test public void otherPortsReadsWithoutTouchingTheWriterFiles()throws Exception {
        // 決定 B・推奨 4: ほかの枠の設定は素で読み、書きかけ（.new）を消さない・書かない。
        // Decision B, recommendation 4: other slots' settings are read raw; an in-progress write (.new) is not deleted and nothing is written.
        var root=java.nio.file.Files.createTempDirectory("distributak-ports-").toFile();
        var first=settingsOf(root,0);
        java.nio.file.Files.write(first.toPath(),new StateSettings(50123,0,0,0,0).encode());
        var writing=new java.io.File(first+".new");
        java.nio.file.Files.write(writing.toPath(),new byte[]{1,2});
        long modified=first.lastModified();
        assertEquals(Set.of(50123),LanSupport.otherPorts(root,1));
        assertTrue(writing.exists());
        assertEquals(modified,first.lastModified());
        // 自分の枠は数えない。
        // The own slot is not counted.
        assertEquals(Set.of(),LanSupport.otherPorts(root,0));
    }
    @Test public void otherPortsPrefersTheBackupOfALegacyWrite()throws Exception {
        // 古い AtomicFile は書くあいだ元を .bak に残すので、.bak があればそちらを読む。
        // An old AtomicFile keeps the original in .bak while writing, so .bak is read when it exists.
        var root=java.nio.file.Files.createTempDirectory("distributak-ports-").toFile();
        var first=settingsOf(root,0);
        java.nio.file.Files.write(new java.io.File(first+".bak").toPath(),new StateSettings(50200,0,0,0,0).encode());
        java.nio.file.Files.write(first.toPath(),new byte[]{1});
        assertEquals(Set.of(50200),LanSupport.otherPorts(root,1));
        assertTrue(new java.io.File(first+".bak").exists());
    }
    @Test public void otherPortsSkipsBrokenLinkedAndMissingSlotsWithoutThrowing()throws Exception {
        var root=java.nio.file.Files.createTempDirectory("distributak-ports-").toFile();
        assertEquals(Set.of(),LanSupport.otherPorts(root,0));
        var first=settingsOf(root,0);
        java.nio.file.Files.write(first.toPath(),new byte[]{1,2,3});
        assertEquals(Set.of(),LanSupport.otherPorts(root,1));
        assertArrayEquals(new byte[]{1,2,3},java.nio.file.Files.readAllBytes(first.toPath()));
        // 1 つ目の初回の道から呼ぶので、2 つ目がリンクでも投げない。
        // It is called on the first slot's first-draw path, so it does not throw even when the second is a link.
        var elsewhere=java.nio.file.Files.createDirectories(root.toPath().resolve("elsewhere"));
        java.nio.file.Files.write(elsewhere.resolve("settings.bin"),new StateSettings(50300,0,0,0,0).encode());
        java.nio.file.Files.createSymbolicLink(GroupSlot.of(root,1).directory.toPath(),elsewhere);
        assertEquals(Set.of(),LanSupport.otherPorts(root,0));
    }
}
