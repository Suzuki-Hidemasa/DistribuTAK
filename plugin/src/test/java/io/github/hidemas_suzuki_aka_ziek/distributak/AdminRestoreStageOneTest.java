// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 控えから管理者の席を戻す段階 1 のプラグインの動き（第14段。04 §8.1）。
 * <p>
 * Plugin behaviour of stage 1 of restoring the administrator seat from the backup (stage 14, 04 §8.1).
 */
public class AdminRestoreStageOneTest {
    static LanGroup group(LanControllerHarness h)throws Exception{return UnknownOnlineTest.group(h);}
    static AdminKeyBackup backupOf(LanControllerHarness h)throws Exception{
        h.controller.showAdminBackup(h.controller.ticket(),512);h.drain();
        assertNotNull(h.ui.backupPixels);
        return AdminBackupScreenTest.read(h.ui.backupPixels);
    }
    static long bound(LanGroup group){
        return group.state.administrators().bindings().stream().filter(b->b.state()==AdminBinding.State.BOUND).count();
    }
    static UnknownOnlineTest.Pair ready()throws Exception{
        var p=new UnknownOnlineTest.Pair();
        try{
            AdministrationButtonsTest.prepare(p);
            LanProofRenewalTest.until(()->group(p.m).state.administrators().version()==group(p.a).state.administrators().version(),p.a,p.m);
            return p;
        }catch(Exception|AssertionError failure){p.close();throw failure;}
    }
    static void restore(UnknownOnlineTest.Pair p,AdminKeyBackup backup){
        p.m.controller.restoreAdministrator(backup,p.m.controller.ticket());p.m.drain();
    }
    @Test public void memberSavesNewKeyAndOtherAdministratorAcceptsNPlusOne()throws Exception{
        try(var p=ready()){
            long n=group(p.m).state.administrators().version();
            var backup=backupOf(p.a);
            restore(p,backup);
            // 控えは閉じている。
            // The backup is closed.
            assertThrows(IllegalStateException.class,backup::takeSecret);
            var m=group(p.m);
            assertTrue(m.isAdministrator());assertEquals(n+1,m.state.administrators().version());assertEquals(2,bound(m));
            try(var saved=p.m.disk.load(p.wall)){assertTrue(saved.isAdministrator());assertEquals(n+1,saved.state.administrators().version());}
            // 段階 1 の記録（戻した鍵が外側に署名したもの）が相手に届き、相手も N+1 を受ける。
            // The stage-1 records (outer layer signed by the restored key) reach the peer, which also accepts N+1.
            LanProofRenewalTest.until(()->group(p.a).state.administrators().version()==n+1,p.a,p.m);
            assertEquals(2,bound(group(p.a)));
            for(String line:p.m.logs)assertFalse(line.contains("admin-key"));
        }
    }
    @Test public void saveFailureLeavesVersionAndPublishesNothing()throws Exception{
        try(var p=ready()){
            long n=group(p.m).state.administrators().version();
            var backup=backupOf(p.a);
            p.m.disk.failSave=true;restore(p,backup);p.m.disk.failSave=false;
            assertThrows(IllegalStateException.class,backup::takeSecret);
            assertFalse(group(p.m).isAdministrator());assertEquals(n,group(p.m).state.administrators().version());
            assertNotNull(p.m.endpoint());assertTrue(p.m.ui.last.text.contains(LanController.RESTORE_UNAVAILABLE));
            for(int i=0;i<20;i++){p.a.tick();p.m.tick();}
            assertEquals(n,group(p.a).state.administrators().version());
        }
    }
    @Test public void failureAfterSaveStopsWithSavedSeatAndPublishesNothing()throws Exception{
        try(var p=ready()){
            long n=group(p.m).state.administrators().version();
            var backup=backupOf(p.a);
            p.m.disk.afterMembership=()->{throw new IllegalStateException("保存後に中断しました");};
            restore(p,backup);
            LanProofRenewalTest.until(()->p.m.endpoint()==null,p.a,p.m);
            assertTrue((boolean)LanControllerHarness.field(p.m.controller,"committedNotApplied"));
            try(var saved=p.m.disk.load(p.wall)){assertTrue(saved.isAdministrator());assertEquals(n+1,saved.state.administrators().version());}
            for(int i=0;i<20;i++)p.a.tick();
            assertEquals(n,group(p.a).state.administrators().version());
        }
    }
    @Test public void readButtonOnlyForMemberAndDiscardedTaskClosesBackup()throws Exception{
        try(var p=ready()){
            p.a.tick();p.m.tick();
            assertTrue(p.m.ui.last.restore);assertFalse(p.a.ui.last.restore);
            var backup=backupOf(p.a);
            p.m.controller.close();
            p.m.controller.restoreAdministrator(backup,p.m.controller.ticket());p.m.drain();
            assertThrows(IllegalStateException.class,backup::takeSecret);
        }
    }
    @Test public void administratorCannotRestoreAndBackupIsClosed()throws Exception{
        try(var p=ready()){
            long n=group(p.a).state.administrators().version();
            var backup=backupOf(p.a);
            p.a.controller.restoreAdministrator(backup,p.a.controller.ticket());p.a.drain();
            assertThrows(IllegalStateException.class,backup::takeSecret);
            assertEquals(n,group(p.a).state.administrators().version());
            assertTrue(p.a.ui.last.text.contains(LanController.RESTORE_UNAVAILABLE));
        }
    }
}
