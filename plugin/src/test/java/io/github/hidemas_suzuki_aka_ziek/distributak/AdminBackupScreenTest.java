// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 管理者の鍵の控えを出す画面の動き（第14段。04 §8.1）。
 * <p>
 * Behaviour of showing the administrator key backup (stage 14, 04 §8.1).
 */
public class AdminBackupScreenTest {
    static AdminKeyBackup read(byte[] pixels)throws Exception{return InvitationQr.decode(pixels,512,512,InvitationQr::parseBackup);}
    @Test public void administratorShowsOwnBoundKeyOnlyAsPixels()throws Exception{
        try(var h=new LanControllerHarness()){
            h.create();var group=LanBehaviourWiringTest.group(h);
            assertTrue(h.ui.last.backup);
            h.controller.showAdminBackup(h.controller.ticket(),512);h.drain();
            assertEquals(1,h.ui.backups);assertNotNull(h.ui.backupPixels);
            // 状態の文は、画面に出したあとで変わる。
            // The status text changes only after it is on screen.
            h.drain();
            try(var backup=read(h.ui.backupPixels)){
                assertArrayEquals(Crypto.ed25519Public(group.administratorSecret),backup.administratorKey());
                assertArrayEquals(group.groupId,backup.groupId());
            }
            // 控えの文字列は記録にも状態の文にも出ない。
            // The backup string appears neither in the log nor in the status text.
            for(String line:h.logs)assertFalse(line.contains("admin-key"));
            for(String text:h.ui.statusTexts)assertFalse(text.contains("admin-key"));
            assertTrue(h.ui.last.text.contains("控え"));
            // 招待の QR とは別の口で出す。
            // It is shown through a different entry from the invitation QR code.
            assertEquals(0,h.ui.qrs);
        }
    }
    @Test public void staleScreenShowsNothing()throws Exception{
        try(var h=new LanControllerHarness()){
            h.create();var ticket=h.controller.ticket();h.ui.hideSensitive();
            h.controller.showAdminBackup(ticket,512);h.drain();h.drain();
            assertEquals(0,h.ui.backups);
            assertFalse(h.ui.last.text.contains("表示しました"));
        }
    }
    @Test public void memberCannotShowBackup()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            assertFalse(p.m.ui.last.backup);
            p.m.controller.showAdminBackup(p.m.controller.ticket(),512);p.m.drain();
            assertEquals(0,p.m.ui.backups);
            assertTrue(p.m.ui.last.text.contains("控えを出せません"));
        }
    }
    @Test public void backupReaderRejectsOtherKinds()throws Exception{
        try(var invitation=new Invitation(new byte[]{(byte)192,(byte)168,1,2},54321,new byte[32],new byte[32],new byte[32],new byte[32])){
            byte[] pixels=InvitationQr.encode(invitation,512);
            assertThrows(IllegalArgumentException.class,()->read(pixels));
        }
        assertThrows(IllegalArgumentException.class,()->InvitationQr.parseBackup("distributak://admin-key#"+"A".repeat(200)));
    }
}
