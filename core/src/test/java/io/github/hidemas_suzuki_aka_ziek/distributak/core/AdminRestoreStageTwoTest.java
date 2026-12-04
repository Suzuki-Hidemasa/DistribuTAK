// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak.core;

import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.AdminStateTrust;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerdict;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.dht.ManagedVerifier;
import java.security.SecureRandom;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 案 A の段階 2（04 §8.1）。段階 1 で足した新しい鍵が、既存の「管理者を外す」手順（{@link GroupAdministration.Preparation}）で、
 * 戻した鍵を外す版 N+2 を出せること。戻した鍵がただ 1 人の管理者でも、名簿に載せたメンバーの証明書・失効の一覧・告知が N+2 で通り、戻し先とのセッションが閉じないこと。
 * 名簿に無いメンバーと、メンバーどうしのセッションの今の動きも固定する。
 * <p>
 * Stage 2 of option A (04 §8.1). The new key added in stage 1 can publish version N+2, which removes the restored key, with the existing
 * "remove an administrator" procedure ({@link GroupAdministration.Preparation}). Even when the restored key is the only administrator,
 * the certificates of members in the directory, the revocation list and announcements pass at N+2, and sessions with the restoring device are not closed.
 * It also pins the current behaviour for a member not in the directory and for sessions between members.
 */
class AdminRestoreStageTwoTest {
    final GroupAdministrationTest t=new GroupAdministrationTest();
    final SessionManagerTest f=t.f;

    void first(SessionManagerTest.Node from,SessionManagerTest.Node to) {
        var reply=to.sessions.receive(from.sessions.start(to.id).packet());
        var confirmation=from.sessions.receive(reply.outbound().get(0).packet());to.sessions.receive(confirmation.outbound().get(0).packet());
    }

    @Test void stageTwoRemovesTheSoleRestoredAdministratorWithTheExistingPreparation() {
        // a は A の鍵を持っていた端末（なくした）、b は戻し先、m はほかのメンバー。
        // a is the device that held key A (lost), b is the restoring device, and m is another member.
        // m2 はもう 1 台のオンラインのメンバー、o は戻し先の名簿に無いメンバー（戻し先から見てオフライン。m とだけつながる）。
        // m2 is another online member, and o is a member not in the restoring device's directory (offline from the restoring device; connected only to m).
        try(var a=f.new Node(1);var b=f.new Node(2);var m=f.new Node(3);var o=f.new Node(4);var m2=f.new Node(5);
                var ga=t.service(a,true);var gm=t.service(m,false);var gm2=t.service(m2,false)) {
            byte[] aKey=Crypto.ed25519Public(f.admin);
            // 版 1: A がただ 1 人の管理者で、a に BOUND。
            // Version 1: A is the only administrator and is BOUND to a.
            var one=AdminRecords.administrators(f.group,1,f.time.millis,ga.bindings(),f.admin);
            for(var node:List.of(a,b,m,o,m2))assertTrue(node.state.acceptAdministrators(one,v->fail()));
            f.connect(m,o);f.connect(m,m2);
            String exported=AdminKeyBackup.export(f.admin,a.state.administrators(),a.id);
            // 段階 1（N+1 = 版 2）。
            // Stage 1 (N+1 = version 2).
            byte[] newSecret;
            try(var restored=AdminRestore.prepare(AdminKeyBackup.decode(exported),b.state,b.cert,b.identity,new SecureRandom())) {
                var verifier=new ManagedVerifier(new AdminStateTrust(m.state),f.time);
                assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judgeStore(restored.latestRecord(),null,b.id).status());
                for(var node:List.of(b,m,o,m2))assertTrue(node.state.acceptAdministrators(restored.administrators(),v->fail()));
                newSecret=restored.newAdministratorSecret();
            }
            try(var gb=new GroupAdministration(b.state,b.cert,b.identity,b.secret,newSecret,f.time,()->f.time.nanos,new SecureRandom())) {
                byte[] newKey=Crypto.ed25519Public(newSecret);
                assertTrue(gb.isAdministrator());
                // 新しい管理者の名簿は自分だけ。オンラインのメンバーを、認証済みの FIRST で名簿に載せる。
                // The new administrator's directory holds only itself. Online members are registered from an authenticated FIRST.
                f.connect(b,m);f.connect(b,m2);
                f.time.advance(6);first(m,b);first(m2,b);
                gb.authenticatedFirst(b.sessions,m.id);gb.authenticatedFirst(b.sessions,m2.id);
                assertNotNull(gb.directory().get(m.id));assertNotNull(gb.directory().get(m2.id));
                assertNull(gb.directory().get(o.id));
                // 段階 2（N+2 = 版 3）: 既存の手順で A を外す。自分の証明書と、A が署名した m の証明書を出し直す。
                // Stage 2 (N+2 = version 3): remove A with the existing procedure, reissuing our own certificate and m's certificate signed by A.
                f.time.advance(6);
                var preparation=gb.prepareRemoval(b.sessions,List.of(aKey),false);
                assertEquals(2,preparation.incomplete());
                preparation.reissue(c->{});
                assertArrayEquals(newKey,gb.certificate().signer());
                b.sessions.updateLocalCertificate(gb.certificate());b.cert=gb.certificate();
                var delivery=preparation.next(m.id,c->{});
                var reissued=gm.receiveCertificateDelivery(m.sessions,b.id,m.sessions.sessionId(b.id),delivery,c->{});
                assertArrayEquals(newKey,reissued.signer());
                m.sessions.updateLocalCertificate(reissued);m.cert=reissued;
                var delivery2=preparation.next(m2.id,c->{});
                var reissued2=gm2.receiveCertificateDelivery(m2.sessions,b.id,m2.sessions.sessionId(b.id),delivery2,c->{});
                m2.sessions.updateLocalCertificate(reissued2);m2.cert=reissued2;
                f.time.advance(6);first(m,b);first(m2,b);
                assertTrue(preparation.confirm(m.id));assertTrue(preparation.confirm(m2.id));
                var removal=preparation.commit();
                preparation.publish(removal,s->{},c->{});
                assertEquals(3,b.state.administrators().version());
                assertFalse(b.state.administrators().hasEntry(aKey));
                assertEquals(1,b.state.administrators().entries().size());
                // m も N+2 を受け入れる。
                // m also accepts N+2.
                gm.persist(gm.received(removal.administrators(),removal.revocations()),s->{},c->{});
                gm2.persist(gm2.received(removal.administrators(),removal.revocations()),s->{},c->{});
                assertEquals(3,m.state.administrators().version());
                // メンバーどうし（m と m2）のセッションは、N+2 で一度閉じる（相手の古い証明書が A の署名なので）。1 通目だけでは作り直せず、
                // 出し直した証明書を知ってから作り直せる（今の動き）。
                // The session between members (m and m2) closes once at N+2 (the peer's old certificate is signed by A). It cannot be rebuilt from a FIRST alone,
                // and is rebuilt after learning the reissued certificate (the current behaviour).
                assertFalse(m.sessions.isEstablished(m2.id));assertFalse(m2.sessions.isEstablished(m.id));
                f.time.advance(6);
                assertThrows(SecurityException.class,()->first(m,m2));
                m.sessions.rememberPeer(m2.cert);m2.sessions.rememberPeer(m.cert);
                f.time.advance(6);first(m,m2);
                assertTrue(m.sessions.isEstablished(m2.id));assertTrue(m2.sessions.isEstablished(m.id));
                // 名簿に無かった o の証明書は A の署名のままなので、N+2 に進んだ m はそれを断り、m と o のセッションは、o が N+2 を受け取る前でも m の側で切れる（今の動き）。
                // o was not in the directory, so its certificate is still signed by A. m, now at N+2, refuses it, and the m-o session is cut on m's side even before o receives N+2 (the current behaviour).
                assertThrows(SecurityException.class,()->m.state.verifyCertificate(o.cert,o.cert.field(1)));
                assertFalse(m.sessions.isEstablished(o.id));
                assertEquals(UdpEndpoint.CloseReason.RUNNING,o.state.localCertificateReason(o.cert,o.cert.field(1)));
                // o が N+2 を受け取ると、自分の証明書が通らなくなり、セッションを閉じる（入り直しが要る）。
                // When o receives N+2, its own certificate no longer passes and it closes its sessions (it must join again).
                assertTrue(o.state.acceptAdministrators(removal.administrators(),v->fail()));
                assertEquals(UdpEndpoint.CloseReason.LOCAL_CERTIFICATE_INVALID,o.state.localCertificateReason(o.cert,o.cert.field(1)));
                assertFalse(o.sessions.isEstablished(m.id));
                assertTrue(o.sessions.isClosed());
                // ほかのメンバーの証明書・失効の一覧は、新しい版で通る。
                // Other members' certificates and the revocation list pass at the new version.
                assertEquals(UdpEndpoint.CloseReason.RUNNING,m.state.localCertificateReason(m.cert,m.cert.field(1)));
                assertDoesNotThrow(()->m.state.verifyCertificate(b.cert,b.cert.field(1)));
                assertArrayEquals(newKey,m.state.revocations().signer());
                // 戻し先（b）との m のセッションは、どちら向きも閉じない。
                // m's session with the restoring device (b) stays open in both directions.
                assertTrue(m.sessions.isEstablished(b.id));
                assertTrue(b.sessions.isEstablished(m.id));
                // 告知は N+2 を指して新しい鍵が出し直す（告知は一覧の版が変わるたびに出し直す今までの決まり）。A の告知は通らない。
                // The announcement is reissued by the new key naming N+2 (the existing rule reissues it whenever the list version changes). A's announcement does not pass.
                var rev=m.state.revocations();var admins=m.state.administrators();
                var announcement=KeyAnnouncement.issue(f.group,newSecret,1,f.time.millis(),rev.version(),Crypto.blake2s(rev.signedBytes()),
                        Crypto.blake2s(new byte[]{1}),admins.version(),Crypto.blake2s(admins.signedBytes()));
                assertDoesNotThrow(()->m.state.verifyAnnouncement(announcement,rev));
                var byRestoredKey=KeyAnnouncement.issue(f.group,f.admin,1,f.time.millis(),rev.version(),Crypto.blake2s(rev.signedBytes()),
                        Crypto.blake2s(new byte[]{1}),admins.version(),Crypto.blake2s(admins.signedBytes()));
                assertThrows(SecurityException.class,()->m.state.verifyAnnouncement(byRestoredKey,rev));
                // 段階 2 のあと、手元の最新が N+2 の端末では、同じ控えからはもう戻せない。
                // After stage 2, a device whose latest list is N+2 can no longer restore from the same backup.
                assertThrows(SecurityException.class,()->AdminRestore.prepare(AdminKeyBackup.decode(exported),m.state,m.cert,m.identity,new SecureRandom()));
            } finally {
                Crypto.wipe(newSecret);
            }
        }
    }

    /**
     * 管理者が A と C の 2 人で、C の端末が戻し先の名簿に無い（オフライン）と、段階 2 の {@code prepareRemoval} は「残る管理者の身元を確かめられない」として断る（今の動き）。
     * C が戻し先と認証済みのセッションを持ち、名簿に載れば、段階 2 に入れる。
     * <p>
     * With two administrators A and C, if C's device is not in the restoring device's directory (offline), {@code prepareRemoval} in stage 2 refuses
     * because the remaining administrator's identity cannot be confirmed (the current behaviour). Once C has an authenticated session with the restoring device and is in the directory, stage 2 can start.
     */
    @Test void stageTwoWaitsForAnotherAdministratorToBeInTheDirectory() {
        try(var a=f.new Node(1);var b=f.new Node(2);var c=f.new Node(3)) {
            byte[] aKey=Crypto.ed25519Public(f.admin);
            byte[] adminC=AdminRecordsTest.key(49);
            var proofA=AdminControl.keyProof(f.group,new byte[16],0,a.identity,f.admin);
            var proofC=AdminControl.keyProof(f.group,new byte[16],0,c.identity,adminC);
            var one=AdminRecords.administrators(f.group,1,f.time.millis,List.of(AdminBinding.bound(aKey,a.id,proofA.encode()),
                    AdminBinding.bound(proofC.administratorKey(),c.id,proofC.encode())),f.admin);
            for(var node:List.of(a,b,c))assertTrue(node.state.acceptAdministrators(one,v->fail()));
            byte[] newSecret;
            try(var restored=AdminRestore.prepare(AdminKeyBackup.decode(AdminKeyBackup.export(f.admin,a.state.administrators(),a.id)),b.state,b.cert,b.identity,new SecureRandom())) {
                for(var node:List.of(b,c))assertTrue(node.state.acceptAdministrators(restored.administrators(),v->fail()));
                newSecret=restored.newAdministratorSecret();
            }
            try(var gb=new GroupAdministration(b.state,b.cert,b.identity,b.secret,newSecret,f.time,()->f.time.nanos,new SecureRandom())) {
                assertNull(gb.directory().get(c.id));
                assertThrows(SecurityException.class,()->gb.prepareRemoval(b.sessions,List.of(aKey),false));
                f.connect(b,c);
                f.time.advance(6);first(c,b);
                gb.authenticatedFirst(b.sessions,c.id);
                assertNotNull(gb.prepareRemoval(b.sessions,List.of(aKey),false));
            } finally {
                Crypto.wipe(newSecret);
            }
        }
    }
    /**
     * 段階 2 の前に、同じ N から作った別の N+1（控えか戻した秘密を持つ別の者のもの）が順位で勝つと、戻し先の新しい鍵は一覧から消え、
     * {@link GroupAdministration} は新しい鍵の秘密を消して名簿も空にし、進行中の段階 2 の手順も取り消される（04 §8.1。今の動き）。
     * <p>
     * If, before stage 2, another N+1 made from the same N (by someone else holding the backup or the restored secret) wins on rank, the restoring device's new key leaves the list,
     * {@link GroupAdministration} wipes the new key's secret and clears its directory, and the stage-2 procedure in progress is cancelled (04 §8.1, the current behaviour).
     */
    @Test void aCompetingStageOneThatWinsDropsTheNewKeyAndCancelsStageTwo() {
        try(var a=f.new Node(1);var b=f.new Node(2);var m=f.new Node(3);var d=f.new Node(4);var ga=t.service(a,true)) {
            byte[] aKey=Crypto.ed25519Public(f.admin);
            var one=AdminRecords.administrators(f.group,1,f.time.millis,ga.bindings(),f.admin);
            for(var node:List.of(a,b,m,d))assertTrue(node.state.acceptAdministrators(one,v->fail()));
            String exported=AdminKeyBackup.export(f.admin,a.state.administrators(),a.id);
            byte[] newSecret;
            try(var restored=AdminRestore.prepare(AdminKeyBackup.decode(exported),b.state,b.cert,b.identity,new SecureRandom())) {
                assertTrue(b.state.acceptAdministrators(restored.administrators(),v->fail()));
                newSecret=restored.newAdministratorSecret();
            }
            try(var gb=new GroupAdministration(b.state,b.cert,b.identity,b.secret,newSecret,f.time,()->f.time.nanos,new SecureRandom())) {
                f.connect(b,m);
                f.time.advance(6);first(m,b);
                gb.authenticatedFirst(b.sessions,m.id);
                var preparation=gb.prepareRemoval(b.sessions,List.of(aKey),false);
                // d が同じ N から、あとの署名時刻で別の N+1 を作る。
                // d builds another N+1 from the same N with a later signing time.
                f.time.advance(6);
                try(var competing=AdminRestore.prepare(AdminKeyBackup.decode(exported),d.state,d.cert,d.identity,new SecureRandom())) {
                    gb.persist(gb.received(competing.administrators(),b.state.revocations()),s->{},c->{});
                }
                assertFalse(b.state.administrators().hasEntry(Crypto.ed25519Public(newSecret)));
                assertFalse(gb.isAdministrator());
                assertThrows(SecurityException.class,gb::directory);
                assertThrows(SecurityException.class,preparation::commit);
            } finally {
                Crypto.wipe(newSecret);
            }
        }
    }

    @Test void advanceVersionKeepsBindingsAndOtherNodesAcceptIt() {
        // N+3 の形: 対応を変えずに版だけを 1 つ進める（04 §8.1）。一般メンバーは作れない。
        // The shape of N+3: advance only the version by one without changing bindings (04 §8.1). An ordinary member cannot make it.
        try(var a=f.new Node(1);var m=f.new Node(3);var ga=t.service(a,true);var gm=t.service(m,false)) {
            var one=AdminRecords.administrators(f.group,1,f.time.millis,ga.bindings(),f.admin);
            for(var node:List.of(a,m))assertTrue(node.state.acceptAdministrators(one,v->fail()));
            var before=a.state.administrators();
            var next=ga.advanceVersion();
            assertEquals(before.version()+1,next.administrators().version());
            assertEquals(before.entries().size(),next.administrators().entries().size());
            for(int i=0;i<before.bindings().size();i++) {
                assertArrayEquals(before.bindings().get(i).administratorKey(),next.administrators().bindings().get(i).administratorKey());
                assertEquals(before.bindings().get(i).state(),next.administrators().bindings().get(i).state());
                assertArrayEquals(before.bindings().get(i).memberId(),next.administrators().bindings().get(i).memberId());
            }
            ga.persist(next,s->{},c->{});
            assertEquals(2,a.state.administrators().version());
            assertTrue(m.state.acceptAdministrators(next.administrators(),v->fail()));
            assertThrows(SecurityException.class,gm::advanceVersion);
        }
    }
}
