// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 管理者の一覧の版を進めたあとでも、招待を出して加入できることを確かめる（04 §4.4、答え 109）。
 * <p>
 * Checks that an invitation can still be issued and joined after the administrator list version advances (04 §4.4, answer 109).
 */
public class InvitationAfterRosterAdvanceTest {
    // 既存の操作（対応のない管理者をすべて外す）で、一覧の版を 1 つ進めた管理者を作る。
    // Build an administrator whose list version advanced by one through an existing operation (remove all unbound administrators).
    static LanControllerHarness advanced()throws Exception {
        var h=new LanControllerHarness(UnknownRemovalTest.disk());
        try{
            var group=LanBehaviourWiringTest.group(h);long before=group.state.administrators().version();
            h.controller.confirmUnknown(UnknownRemovalTest.ask(h));h.drain();
            assertEquals(before+1,group.state.administrators().version());
            return h;
        }catch(Exception|AssertionError e){h.close();throw e;}
    }
    @Test public void newMemberJoinsAfterAdministratorListAdvances()throws Exception {
        try(var admin=advanced();var member=new LanControllerHarness()) {
            long advancedVersion=LanBehaviourWiringTest.group(admin).state.administrators().version();
            member.beginJoin(admin);
            assertFalse(admin.ui.last.text.contains("招待を止めました"));
            LanControllerHarness.until(()->member.ui.last.member&&admin.logs.contains("LAN_MEMBER_ISSUED"),admin,member);
            // 入った端末は、版の進んだ一覧から始める。
            // The joined device starts from the advanced list.
            assertTrue(LanBehaviourWiringTest.group(member).state.administrators().version()>=advancedVersion);
        }
    }
    @Test public void expiredMemberRejoinsAfterAdministratorListAdvances()throws Exception {
        var pair=LanRejoinBehaviourTest.expiredPair();var clock=LanControllerHarness.CLOCK;long advancedVersion;
        // 管理者の側だけ、同じ中身の一覧を 1 つ先の版で署名して保存する。メンバーは古い版のまま残る。
        // Only on the administrator side, sign and save the same list as the next version. The member stays on the older version.
        try(var admin=pair[0].load(clock)){
            var current=admin.state.administrators();advancedVersion=current.version()+1;
            var next=AdminRecords.administrators(admin.groupId,advancedVersion,clock.millis(),current.bindings(),admin.administratorSecret);
            assertTrue(admin.state.acceptAdministrators(next,missing->{}));pair[0].save(admin);
        }
        try(var member=pair[1].load(clock)){assertTrue(member.state.administrators().version()<advancedVersion);}
        try(var admin=new LanControllerHarness(pair[0]);var member=new LanControllerHarness(pair[1])){
            assertEquals(advancedVersion,LanBehaviourWiringTest.group(admin).state.administrators().version());
            member.beginJoin(admin);
            assertFalse(admin.ui.last.text.contains("招待を止めました"));
            LanControllerHarness.until(()->!member.ui.last.busy&&member.ui.last.running,admin,member);
            try(var saved=pair[1].load(clock)){assertEquals(advancedVersion,saved.state.administrators().version());}
        }
    }
    @Test public void rejoinInvitationIsShownAfterAdministratorListAdvances()throws Exception {
        try(var admin=advanced()) {
            admin.controller.showRejoinInvitation(admin.controller.ticket(),64);admin.drain();
            assertFalse(admin.ui.last.text.contains("招待を止めました"));
            assertNotNull(admin.ui.pixels);assertTrue(admin.logs.contains("LAN_INVITATION_SHOWN"));
        }
    }
}
