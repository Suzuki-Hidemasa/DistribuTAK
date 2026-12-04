// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * 戻した鍵の覚えを、版 6 の保存の中の追加の項目として持つ（04 §8.1・state-v6-migration.md。2026-12-05 の利用者の決定 A）。
 * 空のときは前と同じバイト列で、前の保存をそのまま読める。空でない保存を古い版は「余分な値」として読めない（消去はしない）。
 * <p>
 * The restored-key memory is kept as an additional item inside the version-6 save (04 §8.1 and state-v6-migration.md, the user's decision A of 2026-12-05).
 * When empty, the bytes are the same as before and earlier saves are read as they are. An older build cannot read a non-empty save ("extra value"; it does not erase).
 */
public class RestoredMemoryStorageTest {
    final VersionSixStorageTest six=new VersionSixStorageTest();
    static byte[] key(int seed){byte[] value=new byte[32];Arrays.fill(value,(byte)seed);return value;}
    // 版 6 で 1 回保存した平文。
    // The plaintext after one version-6 save.
    byte[] savedSix()throws Exception{
        try(var g=six.group()){six.f.storage().save(g);}
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){six.storage().save(loaded);}
        return six.f.envelope.open(six.f.state.value);
    }
    @Test public void emptyMemoryKeepsTheSavedBytesAndReEncodesIdentically()throws Exception{
        byte[] plain=savedSix();
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            assertTrue(loaded.restored.empty());
            // 末尾は今までどおり DHT の版で終わる（足した項目は無い）。
            // It still ends with the DHT version (no added item).
            assertEquals(loaded.dhtLocalVersion,ByteBuffer.wrap(plain).getLong(plain.length-8));
            byte[] again=loaded.encodeSix(loaded.management,loaded.managementGeneration,loaded.managementDigest,null,loaded.keyVersion);
            assertArrayEquals(plain,again);
        }
    }
    @Test public void memoryRoundTripsThroughTheSaveAndKeepsTheMarkerCheck()throws Exception{
        savedSix();byte[] pending;
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            // 段階 2 を待つ鍵は一覧にある鍵（ここでは自分の管理者の鍵の公開鍵）にする。一覧に無ければ保存の中で外した鍵へ移る。
            // The key waiting for stage 2 is one in the list (here the public key of our own administrator key). If absent from the list, the save moves it to the removed keys.
            pending=io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto.ed25519Public(loaded.administratorSecret);
            loaded.restored=new LanGroup.RestoredMemory(pending,List.of(),List.of(key(8),key(9)));
            six.storage().save(loaded);
        }
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            assertFalse(loaded.storageBlocked);
            assertArrayEquals(pending,loaded.restored.key());
            assertEquals(2,loaded.restored.removed().size());
            assertArrayEquals(key(8),loaded.restored.removed().get(0));assertArrayEquals(key(9),loaded.restored.removed().get(1));
            // 段階 2 を待つ鍵を外した鍵へ移すと、古い順の最後に入る。
            // Moving the pending key to the removed keys appends it as the newest.
            var moved=loaded.restored.removingPending();
            assertNull(moved.key());assertEquals(3,moved.removed().size());assertArrayEquals(pending,moved.removed().get(2));
        }
    }
    /**
     * 段階 2 を待つ鍵が保存する一覧に無いとき、その保存の中で外した鍵へ移る。
     * <p>
     * When the key waiting for stage 2 is absent from the list being saved, that save moves it to the removed keys.
     */
    @Test public void pendingKeyAbsentFromTheSavedListMovesToRemoved()throws Exception{
        savedSix();
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            loaded.restored=LanGroup.RestoredMemory.EMPTY.withPending(key(7),List.of());
            six.storage().save(loaded);
            assertNull(loaded.restored.key());assertArrayEquals(key(7),loaded.restored.removed().get(0));
        }
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            assertNull(loaded.restored.key());assertEquals(1,loaded.restored.removed().size());assertArrayEquals(key(7),loaded.restored.removed().get(0));
        }
    }
    /**
     * 段階 1 の記録は 0 件か 2 件だけ。1 件の覚えは作れず、保存から読むときも断る（state-v6-migration.md）。
     * <p>
     * The stage-1 records are only 0 or 2. Memory with one record cannot be made and is refused when read from the save too (state-v6-migration.md).
     */
    @Test public void oneStageOneRecordIsRefused()throws Exception{
        assertThrows(SecurityException.class,()->new LanGroup.RestoredMemory(key(7),List.of(new byte[]{1}),List.of()));
        savedSix();
        try(var loaded=six.storage().load(StorageGroupTest.CLOCK)){
            loaded.restored=new LanGroup.RestoredMemory(io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto.ed25519Public(loaded.administratorSecret),List.of(),List.of());
            six.storage().save(loaded);
        }
        // 段階 2 を待つ鍵の記録の件数（0）を 1 に書き換えると、読み込みを断る（この形では、件数の検査が無くても、続く値を長さ 0 の記録として読んで断る）。
        // Rewriting the record count (0) of the pending key to 1 refuses the load (in this shape it would be refused even without the count check, as the following value is read as a zero-length record).
        byte[] plain=six.f.envelope.open(six.f.state.value);
        int count=plain.length-8;
        assertEquals(0,ByteBuffer.wrap(plain).getInt(count));
        ByteBuffer.wrap(plain).putInt(count,1);
        six.f.state.value=six.f.envelope.seal(plain);
        IOException refused=assertThrows(IOException.class,()->six.storage().load(StorageGroupTest.CLOCK));
        assertEquals("戻した鍵の覚えが違います",refused.getMessage());
    }
    /**
     * 外した鍵と同じ鍵を控えからもう一度戻すと、段階 2 を待つ鍵に入り、外した鍵の側からは消える（両方には入らない）。
     * <p>
     * Restoring from the backup again the same key as a removed key puts it as the key waiting for stage 2 and removes it from the removed keys (it is not in both).
     */
    @Test public void restoringARemovedKeyAgainLeavesItOnlyAsPending(){
        var memory=LanGroup.RestoredMemory.EMPTY.withPending(key(1),List.of()).removingPending().withPending(key(2),List.of()).removingPending();
        assertEquals(2,memory.removed().size());
        var again=memory.withPending(key(1),List.of());
        assertArrayEquals(key(1),again.key());
        assertEquals(1,again.removed().size());assertArrayEquals(key(2),again.removed().get(0));
        var moved=again.removingPending();
        assertNull(moved.key());assertEquals(2,moved.removed().size());assertArrayEquals(key(1),moved.removed().get(1));
    }
    @Test public void removedKeysAreBoundedOldestFirst(){
        var memory=LanGroup.RestoredMemory.EMPTY;
        for(int i=0;i<LanGroup.RestoredMemory.MAX_REMOVED+2;i++)memory=memory.withPending(key(i+1),List.of()).removingPending();
        assertEquals(LanGroup.RestoredMemory.MAX_REMOVED,memory.removed().size());
        assertArrayEquals(key(3),memory.removed().get(0));
    }
    /**
     * 知らない印の追加の項目は、今までどおり「余分な値」として断る（古い版が覚えのある保存を読んだときと同じ扱い）。
     * <p>
     * An additional item with an unknown tag is refused as an "extra value" as before (the same handling as an older build reading a save with memory).
     */
    @Test public void unknownTrailingItemIsRefusedAsBefore()throws Exception{
        byte[] plain=savedSix();
        byte[] appended=Arrays.copyOf(plain,plain.length+1);appended[plain.length]=2;
        six.f.state.value=six.f.envelope.seal(appended);
        IOException refused=assertThrows(IOException.class,()->six.storage().load(StorageGroupTest.CLOCK));
        assertEquals("保存した記録に余分な値があります",refused.getMessage());
    }
}
