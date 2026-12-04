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
 * 戻した鍵を外す版 N+2 を出せること。戻した鍵がただ 1 人の管理者でも、ほかのメンバーの証明書・失効の一覧・告知が N+2 で通り、セッションが閉じないこと。
 * <p>
 * Stage 2 of option A (04 §8.1). The new key added in stage 1 can publish version N+2, which removes the restored key, with the existing
 * "remove an administrator" procedure ({@link GroupAdministration.Preparation}). Even when the restored key is the only administrator,
 * other members' certificates, the revocation list and announcements pass at N+2, and sessions are not closed.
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
        try(var a=f.new Node(1);var b=f.new Node(2);var m=f.new Node(3);var ga=t.service(a,true);var gm=t.service(m,false)) {
            byte[] aKey=Crypto.ed25519Public(f.admin);
            // 版 1: A がただ 1 人の管理者で、a に BOUND。
            // Version 1: A is the only administrator and is BOUND to a.
            var one=AdminRecords.administrators(f.group,1,f.time.millis,ga.bindings(),f.admin);
            for(var node:List.of(a,b,m))assertTrue(node.state.acceptAdministrators(one,v->fail()));
            String exported=AdminKeyBackup.export(f.admin,a.state.administrators(),a.id);
            // 段階 1（N+1 = 版 2）。
            // Stage 1 (N+1 = version 2).
            byte[] newSecret;
            try(var restored=AdminRestore.prepare(AdminKeyBackup.decode(exported),b.state,b.cert,b.identity,new SecureRandom())) {
                var verifier=new ManagedVerifier(new AdminStateTrust(m.state),f.time);
                assertEquals(ManagedVerdict.Status.ACCEPTED,verifier.judgeStore(restored.latestRecord(),null,b.id).status());
                for(var node:List.of(b,m))assertTrue(node.state.acceptAdministrators(restored.administrators(),v->fail()));
                newSecret=restored.newAdministratorSecret();
            }
            try(var gb=new GroupAdministration(b.state,b.cert,b.identity,b.secret,newSecret,f.time,()->f.time.nanos,new SecureRandom())) {
                byte[] newKey=Crypto.ed25519Public(newSecret);
                assertTrue(gb.isAdministrator());
                // 新しい管理者の名簿は自分だけ。オンラインのメンバーを、認証済みの FIRST で名簿に載せる。
                // The new administrator's directory holds only itself. Online members are registered from an authenticated FIRST.
                f.connect(b,m);
                f.time.advance(6);first(m,b);
                gb.authenticatedFirst(b.sessions,m.id);
                assertNotNull(gb.directory().get(m.id));
                // 段階 2（N+2 = 版 3）: 既存の手順で A を外す。自分の証明書と、A が署名した m の証明書を出し直す。
                // Stage 2 (N+2 = version 3): remove A with the existing procedure, reissuing our own certificate and m's certificate signed by A.
                f.time.advance(6);
                var preparation=gb.prepareRemoval(b.sessions,List.of(aKey),false);
                assertEquals(1,preparation.incomplete());
                preparation.reissue(c->{});
                assertArrayEquals(newKey,gb.certificate().signer());
                b.sessions.updateLocalCertificate(gb.certificate());b.cert=gb.certificate();
                var delivery=preparation.next(m.id,c->{});
                var reissued=gm.receiveCertificateDelivery(m.sessions,b.id,m.sessions.sessionId(b.id),delivery,c->{});
                assertArrayEquals(newKey,reissued.signer());
                m.sessions.updateLocalCertificate(reissued);m.cert=reissued;
                f.time.advance(6);first(m,b);
                assertTrue(preparation.confirm(m.id));
                var removal=preparation.commit();
                preparation.publish(removal,s->{},c->{});
                assertEquals(3,b.state.administrators().version());
                assertFalse(b.state.administrators().hasEntry(aKey));
                assertEquals(1,b.state.administrators().entries().size());
                // m も N+2 を受け入れる。
                // m also accepts N+2.
                gm.persist(gm.received(removal.administrators(),removal.revocations()),s->{},c->{});
                assertEquals(3,m.state.administrators().version());
                // ほかのメンバーの証明書・失効の一覧は、新しい版で通る。
                // Other members' certificates and the revocation list pass at the new version.
                assertEquals(UdpEndpoint.CloseReason.RUNNING,m.state.localCertificateReason(m.cert,m.cert.field(1)));
                assertDoesNotThrow(()->m.state.verifyCertificate(b.cert,b.cert.field(1)));
                assertArrayEquals(newKey,m.state.revocations().signer());
                // セッションはどちら向きも閉じない。
                // Sessions stay open in both directions.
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
                // 段階 2 のあとは、同じ控えからはもう戻せない。
                // After stage 2 the same backup can no longer be restored.
                assertThrows(SecurityException.class,()->AdminRestore.prepare(AdminKeyBackup.decode(exported),m.state,m.cert,m.identity,new SecureRandom()));
            } finally {
                Crypto.wipe(newSecret);
            }
        }
    }
}
