// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 付与が保存の前に取り消され、一覧に BOUND で載るが秘密を持たない本人を、
 * ほかの管理者が既存の「管理者から外す」で外してから「管理者にする」で付け直せることを確かめる（DTAK-30、04 §4.5）。
 * <p>
 * Checks that a member whose grant was cancelled before storage, and who is listed as BOUND without the secret,
 * can be re-granted by another administrator removing the entry with the existing "remove administrator" and then using "make administrator" (DTAK-30, 04 §4.5).
 */
public class GrantReattachTest {
    // 本人の画面の固定文は、外してから付け直してもらう手順を案内する。
    // The member's fixed text guides the procedure of being removed and then re-granted.
    @Test public void cancelledTextGuidesRemovalAndRegrant(){
        assertTrue(LanController.GRANT_CANCELLED.startsWith("管理者の権限を受け取れなかったため、操作を取り消しました"));
        assertTrue(LanController.GRANT_CANCELLED.contains("ほかの管理者に、管理者から外してから"));
        assertTrue(LanController.GRANT_CANCELLED.contains("管理者にする"));
    }
    // 取り消された状態 → ほかの管理者が外す → 呼び名を付け直す → 管理者にする → 本人が管理者になる。
    // Cancelled state -> another administrator removes -> renames -> makes administrator -> the member becomes an administrator.
    @Test public void removalThenOfferRegrantsCancelledMember()throws Exception{
        try(var p=new UnknownOnlineTest.Pair()){
            AdministrationButtonsTest.prepare(p);p.m.controller.requestAdministration(p.m.controller.ticket());p.m.drain();
            p.m.controller.confirmManagement(p.m.ui.confirmation);p.m.drain();
            LanProofRenewalTest.until(()->!((Map<?,?>)LanControllerHarness.field(p.a.controller,"administrationRequests")).isEmpty(),p.a,p.m);
            var a=UnknownOnlineTest.group(p.a);var member=UnknownOnlineTest.group(p.m);var basis=a.state.administrators();
            var service=(GroupAdministration)LanControllerHarness.field(p.a.controller,"incomingAdministration");
            var sessions=(SessionManager)LanControllerHarness.field(p.a.controller,"managedSessions");
            var candidate=service.approve(sessions,member.id());
            // 管理者の側は、間の版と付与の版を保存する（GrantRetryInvestigationTest と同じ並び）。
            // The administrator saves the bridge version and the grant version (same order as GrantRetryInvestigationTest).
            var bridge=AdminRecords.administrators(a.groupId,basis.version()+1,p.wall.millis(),basis.bindings(),a.administratorSecret);
            assertTrue(a.state.acceptAdministrators(bridge,v->fail()));
            var grant=AdminRecords.administrators(a.groupId,bridge.version()+1,p.wall.millis(),candidate.administrators().bindings(),a.administratorSecret);
            assertTrue(a.state.acceptAdministrators(grant,v->fail()));p.a.disk.save(a);
            var future=ManagedDhtRecord.issue(DhtKeys.LATEST_ADMINS,a.groupId,a.administratorSecret,grant,0,
                    bridge.version(),Crypto.blake2s(bridge.signedBytes()),p.wall.millis(),null);
            var missing=ManagedDhtRecord.issue(DhtKeys.ADMIN_HISTORY,a.groupId,a.administratorSecret,bridge,0,
                    basis.version(),Crypto.blake2s(basis.signedBytes()),p.wall.millis(),null);
            var dht=(LanDht)LanControllerHarness.field(p.m.controller,"dht");var cfg=(LanDht.Config)LanControllerHarness.field(dht,"cfg");var store=cfg.management.store();
            assertEquals(DhtWire.StoreStatus.INVALID,store.accept(null,future,false));
            assertEquals(DhtWire.StoreStatus.ACCEPTED,store.accept(null,missing,false));
            // 再試行で付与を取り消し、次の再試行で一般メンバーとして保存する（DTAK-22・31）。
            // The retry cancels the grant, and the next retry saves as an ordinary member (DTAK-22, 31).
            dht.step();
            assertEquals(LanController.GRANT_CANCELLED,LanControllerHarness.field(p.m.controller,"message"));
            dht.step();
            assertEquals(grant.version(),member.state.administrators().version());
            assertFalse(member.isAdministrator());
            int bound=0;
            for(var binding:member.state.administrators().bindings())
                if(binding.state()==AdminBinding.State.BOUND&&Crypto.equal(binding.memberId(),member.id()))bound++;
            assertEquals(1,bound);
            // ほかの管理者が、既存の「管理者から外す」で本人の BOUND の項目を外す。
            // Another administrator removes the member's BOUND entry with the existing "remove administrator".
            p.a.controller.confirmManagement(AdministrationButtonsTest.select(p,LanController.ManagementAction.REMOVE));p.a.drain();
            LanProofRenewalTest.until(()->UnknownOnlineTest.group(p.a).state.administrators().entries().size()==1
                    &&UnknownOnlineTest.group(p.m).state.administrators().version()==UnknownOnlineTest.group(p.a).state.administrators().version()
                    &&LanControllerHarness.field(p.a.controller,"preparation")==null,p.a,p.m);
            assertFalse(UnknownOnlineTest.group(p.m).isAdministrator());
            // 外すと呼び名も消えるので、付け直してから「管理者にする」を押す。
            // Removal also deletes the label, so rename the member before "make administrator".
            assertTrue(UnknownOnlineTest.group(p.a).management.aliases.isEmpty());
            p.a.controller.confirmManagement(NamingScreenTest.reconnect(p));p.a.drain();
            p.a.controller.setLabel(p.a.ui.input,NamingScreenTest.label());p.a.drain();
            p.a.controller.confirmManagement(p.a.ui.confirmation);p.a.drain();
            LanProofRenewalTest.until(()->UnknownOnlineTest.group(p.m).state.administrators().version()==UnknownOnlineTest.group(p.a).state.administrators().version(),p.a,p.m);
            p.a.controller.confirmManagement(AdministrationButtonsTest.select(p,LanController.ManagementAction.OFFER));p.a.drain();
            LanProofRenewalTest.until(()->UnknownOnlineTest.group(p.m).isAdministrator(),p.a,p.m);
            try(var restored=p.m.disk.load(p.wall)){
                assertTrue(restored.isAdministrator());assertEquals(2,restored.state.administrators().entries().size());
            }
        }
    }
}
