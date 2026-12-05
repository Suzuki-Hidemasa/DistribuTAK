// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.content.Context;
import android.security.keystore.*;
import android.util.AtomicFile;
import java.io.*;
import java.security.*;
import java.time.Clock;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.Crypto;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncState;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.ExternalMarks;

/** ATAKのUIDの内部領域だけを使う。操作はControllerの作業スレッドと核のjoinスレッドから呼ぶ。
 * 同時には呼ばず、Controllerが口のcloseでjoinの終了を待ってから確定・取消・消去する。 */
final class AndroidStateStore implements LanRuntime.Storage {
    private final AtomicFile state,settings,completed,joining,sync,external,position;
    private final File directory,root;
    private final GroupSlot slot;
    private final StateEnvelope envelope;
    private final GroupStateStorage groups;
    int port;
    boolean erased;
    /**
     * 1 つ目のグループの保存を開く。保存先と別名は複数のグループより前のまま。
     * <p>
     * Opens the first group's store. The directory and alias are the same as before multiple groups.
     */
    AndroidStateStore(Context host)throws Exception {this(host,GroupSlot.of(root(host),0));}
    /**
     * 枠の保存を開く。2 つ目以降は目録に書いた枠だけを開く（04 §8.4）。
     * <p>
     * Opens a slot's store. The second and later slots open only when written in the inventory (04 §8.4).
     * @throws SecurityException 保存先と別名の組が違うとき・目録に無い枠のとき。When the directory and alias do not match, or the slot is not in the inventory.
     */
    AndroidStateStore(Context host,GroupSlot requested)throws Exception {
        root=root(host);
        slot=GroupSlot.verify(root,requested.index,requested.directory,requested.alias);
        // 1 つ目は目録を読まない（目録が壊れていても開ける）。
        // The first slot does not read the inventory (it opens even when the inventory is broken).
        inventory(host).admit(slot);
        directory=directory(slot);
        ColdFileStore.clearDirectory(new File(directory,"sync-cache"));
        GroupFiles.resume(slot,MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE);
        joining=new AtomicFile(new File(directory,"joining.bin"));delete(joining);
        state=new AtomicFile(new File(directory,"state.bin"));settings=new AtomicFile(new File(directory,"settings.bin"));
        completed=new AtomicFile(new File(directory,"erased.bin"));
        sync=new AtomicFile(new File(directory,"sync.bin"));
        external=new AtomicFile(new File(directory,"external.bin"));
        position=new AtomicFile(new File(directory,PositionChoice.FILE));
        erased=exists(completed);
        envelope=new StateEnvelope(new StateEnvelope.CipherBox(){
            public StateEnvelope.Sealed seal(byte[] plain,byte[] aad)throws Exception {
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(aad);
                return new StateEnvelope.Sealed(cipher.getIV(),cipher.doFinal(plain));
            }
            public byte[] open(byte[] iv,byte[] ciphertext,byte[] aad)throws Exception {
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,iv));
                cipher.updateAAD(aad);return cipher.doFinal(ciphertext);
            }
        });
        groups=new GroupStateStorage(envelope,new Target(state),source(state,StateEnvelope.MAX_BYTES),new Target(settings),source(settings,StateSettings.MAX_BYTES),
                fixed->android.util.Log.i(LanController.TAG,fixed),new DiskManagementFiles(directory,()->{
                    try{var descriptor=android.system.Os.open(directory.getPath(),android.system.OsConstants.O_RDONLY,0);
                        try{android.system.Os.fsync(descriptor);}finally{android.system.Os.close(descriptor);}
                    }catch(android.system.ErrnoException e){throw new IOException("管理保存先を同期できません",e);}
                }),new StopMarker(new StopMarker.FileRegion(new File(directory,"stop-marker.bin"),()->{
                    try{var descriptor=android.system.Os.open(directory.getPath(),android.system.OsConstants.O_RDONLY,0);
                        try{android.system.Os.fsync(descriptor);}finally{android.system.Os.close(descriptor);}
                    }catch(android.system.ErrnoException e){throw new IOException("停止印の保存先を同期できません",e);}
                }),Thread::sleep));
        boolean valid=false,usableState=exists(state)&&!erased;
        if(exists(settings)) {
            try {
                byte[] config=read(settings,StateSettings.MAX_BYTES);
                try {
                    port=StateSettings.decode(config).port;valid=true;
                }finally{Crypto.wipe(config);}
            }catch(IOException|RuntimeException e){if(!usableState)throw e;}
        }else if(!usableState) {
            // どの枠も、もう片方の枠のポートに当たったら引き直す（04 §8.4・9 章の 39 c）。1 つ目を消去して作り直したときも同じ。
            // ほかの枠の設定は素で読むだけで、書きかけには触れない（LanSupport.otherPorts）。
            // Every slot redraws when it hits the other slot's port (04 §8.4, chapter 9 item 39 c), including the first slot after erasing.
            // The other slot's settings are only read raw; an in-progress write is not touched (LanSupport.otherPorts).
            port=LanSupport.port(new SecureRandom(),LanSupport.otherPorts(root,slot.index));
            writeSettings(port,false);valid=true;
        }
        if(!valid&&!usableState)throw new SecurityException("設定がありません");
    }
    private static File root(Context host){return host.getApplicationContext().getNoBackupFilesDir();}
    private static File directory(GroupSlot slot)throws IOException {
        // リンクの保存先は開かない（ほかの枠を指しうる）。
        // A linked storage directory is not opened (it may point at another slot).
        File directory=slot.checked().directory;
        if(!directory.isDirectory()&&!directory.mkdirs())throw new IOException("保存先を開けません");return directory;
    }
    // AtomicFile の形の印と、AtomicFile の一時ファイルを消す口。
    // Markers in AtomicFile form, and deletion of AtomicFile's temporary files.
    private static final GroupFiles.Markers MARKERS=new GroupFiles.Markers(){
        public boolean exists(File base){return AndroidStateStore.exists(new AtomicFile(base));}
        public void mark(File base)throws Exception{marker(new AtomicFile(base));}
        public void delete(File base)throws Exception{AndroidStateStore.delete(new AtomicFile(base));}
    };
    private static final StoreFiles.Delete ATOMIC_DELETE=file->new AtomicFile(file).delete();
    /**
     * どのグループの枠を持つかの目録。ファイルは no_backup の直下に置く。
     * <p>
     * The inventory of held group slots. The file sits directly under no_backup.
     */
    static GroupInventory inventory(Context host) {
        AtomicFile file=new AtomicFile(new File(root(host),GroupInventory.FILE));
        return new GroupInventory(root(host),new GroupInventory.Blob(){
            public boolean exists(){return AndroidStateStore.exists(file);}
            public byte[] read()throws Exception{return AndroidStateStore.read(file,64);}
            public void write(byte[] bytes)throws Exception{StateEnvelope.writeAtomic(bytes.clone(),new Target(file));}
        });
    }
    /**
     * 起動のときに 2 つ目以降の枠を立ち直らせる。LanGroups だけが呼ぶ。
     * 呼んでよいのは、起動のとき、2 つ目以降の保存を開く前に、作業スレッドでだけ（04 §8.4）。断っても 1 つ目の保存は開ける。
     * <p>
     * Recovers the second and later slots at start. Only LanGroups calls it.
     * Call it only at start, before opening any second or later store, on the worker thread (04 §8.4). Even when it refuses, the first store opens.
     */
    static void recoverGroups(Context host)throws Exception {inventory(host).recover(MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE);}
    /**
     * 空いた枠を目録に書いてから、その保存を開く。開くのに失敗したら、枠を消して目録から外す。LanGroups だけが呼ぶ。
     * <p>
     * Writes a free slot to the inventory, then opens its store. If opening fails, the slot is deleted and dropped from the inventory. Only LanGroups calls it.
     */
    static AndroidStateStore addGroup(Context host)throws Exception {
        return inventory(host).add(slot->new AndroidStateStore(host,slot),MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE);
    }
    /**
     * 2 つ目以降の枠を、そのディレクトリと別名だけ消して外す。LanGroups が、そのグループの制御を止めたあとで呼ぶ。
     * <p>
     * Removes a second or later slot, deleting only its directory and alias. LanGroups calls it after stopping that group's controller.
     */
    static void removeGroup(Context host,int index,Runnable stop,Runnable wipe)throws Exception {
        inventory(host).remove(index,MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE,stop,wipe);
    }
    /**
     * 目録が壊れているときに、利用者の操作で 2 つ目以降の枠をすべて外す（9 章の 38）。1 つ目には触れない。
     * <p>
     * When the inventory is broken, removes every second or later slot on the user's request (chapter 9 item 38). The first slot is not touched.
     */
    static void resetGroups(Context host)throws Exception {inventory(host).reset(MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE);}
    /**
     * 目録にある枠の数を数える（起動のときのメモリの上限を分ける数。9 章の 39 b）。読めないときは 1。目録は書き換えない（読む口は立ち直りと同じ AtomicFile なので、書きかけの残りを片付けることはある）。LanGroups の作業スレッドが動く前に、画面のスレッドで 1 回だけ呼ぶ。
     * <p>
     * Counts the listed slots (the divisor for memory limits at start; chapter 9 item 39 b). 1 when it cannot be read. The inventory is not rewritten (the reader is the same AtomicFile as recovery, so it may tidy a leftover partial write). Called once on the screen thread before the LanGroups worker runs.
     */
    static int listedGroups(Context host) {
        try{return Math.max(1,inventory(host).slots().size());}
        catch(Exception|LinkageError e){return 1;}
    }
    /**
     * LanGroups が使う、この端末の目録と枠の保存の口。
     * <p>
     * The inventory and slot storage operations of this device, used by LanGroups.
     */
    static LanGroups.Slots groupSlots(Context host) {
        Context application=host.getApplicationContext();
        return new LanGroups.Slots(){
            public void recover()throws Exception{recoverGroups(application);}
            public java.util.Set<Integer> listed()throws Exception{return inventory(application).slots();}
            public GroupSlot slot(int index){return GroupSlot.of(root(application),index);}
            public GroupSlot add()throws Exception{return addGroup(application).slot;}
            public void remove(int index)throws Exception{removeGroup(application,index,()->{},()->{});}
            public void reset()throws Exception{resetGroups(application);}
        };
    }
    private static void marker(AtomicFile file)throws IOException {
        FileOutputStream stream=file.startWrite();
        try{stream.write(1);file.finishWrite(stream);}
        catch(IOException|RuntimeException e){file.failWrite(stream);throw e;}
    }
    private static void delete(AtomicFile file)throws IOException {
        file.delete();StoreFiles.remove(file.getBaseFile());
    }
    private static StoreRecovery.EraseTarget eraseTarget(GroupSlot slot,Runnable stop,Runnable wipe) {
        return GroupFiles.target(slot,MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE,stop,wipe,false);
    }
    private static StoreRecovery.EraseTarget initialTarget(GroupSlot slot) {
        return GroupFiles.target(slot,MARKERS,AndroidStateStore::deleteKey,ATOMIC_DELETE,()->{},()->{},true);
    }
    /**
     * 1 つ目のグループを今のとおり消去する（消去済みの印を残す）。消すのは 1 つ目のディレクトリと別名だけ。
     * <p>
     * Erases the first group as today (keeping the erased marker). Only the first directory and alias are removed.
     */
    static AndroidStateStore erase(Context host,Runnable stop,Runnable wipe)throws Exception {return erase(host,GroupSlot.of(root(host),0),stop,wipe);}
    /**
     * 渡された 1 つ目の枠を今のとおり消去する。2 つ目からの枠は外す手順（removeGroup）で消すので、ここでは断る。
     * <p>
     * Erases the given first slot as today. A second or later slot is removed with the removal steps (removeGroup), so it is refused here.
     * @throws SecurityException 1 つ目の枠でないとき・保存先と別名の組が違うとき。When it is not the first slot, or the directory and alias do not match.
     */
    static AndroidStateStore erase(Context host,GroupSlot slot,Runnable stop,Runnable wipe)throws Exception {
        if(slot.index!=0)throw new SecurityException("1 つ目のグループの枠ではありません");
        GroupSlot first=GroupSlot.verify(root(host),0,slot.directory,slot.alias);
        directory(first);
        StoreRecovery.erase(eraseTarget(first,stop,wipe));return new AndroidStateStore(host,first);
    }
    private static boolean exists(AtomicFile file){return file.getBaseFile().exists()||new File(file.getBaseFile()+".bak").exists();}
    private SecretKey key(boolean create)throws Exception {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        if(store.containsAlias(slot.alias))return (SecretKey)store.getKey(slot.alias,null);
        if(!create || exists(state)||exists(sync)||new File(sync.getBaseFile()+".new").exists()||exists(external)||new File(external.getBaseFile()+".new").exists())throw new SecurityException("保存用の鍵がありません");
        KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(slot.alias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setUserAuthenticationRequired(false).build());
        return generator.generateKey();
    }
    private static void deleteKey(String alias)throws Exception {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);store.deleteEntry(alias);
    }
    private static byte[] read(AtomicFile file,int maximum)throws IOException {
        try(var in=file.openRead();var out=new ByteArrayOutputStream()) {
            byte[] buffer=new byte[4096];
            for(int count;(count=in.read(buffer))!=-1;) {
                if(out.size()+count>maximum)throw new IOException("保存の上限を超えています");out.write(buffer,0,count);
            }
            return out.toByteArray();
        }
    }
    private static final class Target implements StateEnvelope.AtomicTarget {
        final AtomicFile file;FileOutputStream stream;
        Target(AtomicFile file){this.file=file;}
        public void begin()throws IOException {stream=file.startWrite();}
        public void write(byte[] bytes)throws IOException {stream.write(bytes);}
        public void commit(){file.finishWrite(stream);stream=null;}
        public void rollback(){file.failWrite(stream);stream=null;}
    }
    private static SyncStateStorage.Source source(AtomicFile file,int maximum) {
        return new SyncStateStorage.Source(){
            public boolean exists(){return AndroidStateStore.exists(file);}
            public byte[] read()throws Exception{return AndroidStateStore.read(file,maximum);}
        };
    }
    private void writeSettings(int port,boolean erased)throws Exception {
        if(erased)throw new SecurityException("設定の値が違います");
        StateEnvelope.writeAtomic(new StateSettings(port,0,0,0,0).encode(),new Target(settings));this.port=port;
    }
    public int port(){return port;}
    public boolean erased(){return erased;}
    public boolean erasing(){return exists(new AtomicFile(new File(directory,"erase.pending")))
            ||exists(new AtomicFile(new File(directory,"initial.pending")));}
    private StoreRecovery.EraseTarget newStateTarget(){return erased?eraseTarget(slot,()->{},()->{}):initialTarget(slot);}
    public void create(LanGroup group)throws Exception {
        if(!StoreRecovery.canCreate(exists(state)&&!erased,erasing()))throw new SecurityException("作成できません");
        try {
            StoreRecovery.create(newStateTarget(),()->save(group),()->delete(completed));
            erased=false;
        }catch(Exception e){erased=exists(completed);throw e;}
    }
    public LanGroup load(Clock clock)throws Exception {
        if(erased||!exists(state))return null;
        LanGroup group=groups.load(clock);
        if(group!=null){if(group.port!=port)android.util.Log.i(LanController.TAG,"LAN_PORT_RESTORED");port=group.port;}
        return group;
    }
    public void save(LanGroup group)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");groups.save(group);
    }
    public io.github.hidemas_suzuki_aka_ziek.distributak.core.CorePersistenceCoordinator.PersistenceHooks persistenceHooks(LanGroup group){return groups.persistenceHooks(group);}
    public void saveDirectory(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.MemberDirectory directory,java.util.Map<String,String> labels)throws Exception{
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");groups.saveDirectory(group,directory,labels);
    }
    public void prepareNetwork(LanGroup group)throws Exception{groups.prepareNetwork(group);}
    public void saveMembership(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecordStore.Snapshot snapshot,byte[] secret)throws Exception{
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");groups.saveMembership(group,snapshot,secret);
    }
    public boolean largeState(){return groups.largeState();}
    public boolean saveIssuedRenewal(LanGroup group,byte[] peerId,byte[] certificate)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");return groups.saveIssuedRenewal(group,peerId,certificate);
    }
    public boolean saveLocalRenewal(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords.Record certificate)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");return groups.saveLocalRenewal(group,certificate);
    }
    public boolean savePeer(LanGroup group,io.github.hidemas_suzuki_aka_ziek.distributak.core.AdminRecords.Record certificate,java.net.InetSocketAddress address)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");return groups.savePeer(group,certificate,address);
    }
    /** DHT の記録の次の版を予約して保存する（04 の 8.3）。呼ぶスレッドは save と同じ。この回は画面・DhtPublisher につながない。 */
    public long reserveDhtVersion(LanGroup group)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");return groups.reserveDhtVersion(group);
    }
    private SyncStateStorage syncStorage() {
        return new SyncStateStorage(envelope,new Target(sync),new SyncStateStorage.Source(){
            public boolean exists(){return AndroidStateStore.exists(sync);}
            public byte[] read()throws Exception{return AndroidStateStore.read(sync,StateEnvelope.SYNC_MAX_BYTES);}
        },externalStorage());
    }
    private ExternalStateStorage externalStorage(){return new ExternalStateStorage(envelope,new Target(external),new SyncStateStorage.Source(){
        public boolean exists(){return AndroidStateStore.exists(external);}
        public byte[] read()throws Exception{return AndroidStateStore.read(external,ExternalMarks.MAX_ENVELOPE_BYTES);}
    });}
    public io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncSpill openSpill(LanGroup group){return openSpill(group,1);}
    /**
     * 退避の 64 MiB と件数を、動いているグループの数で分けて開く（04 §8.4・9 章の 39 b）。1 つのときは今と同じ値。
     * <p>
     * Opens the spill with the 64 MiB and the file count split by the number of running groups (04 §8.4, chapter 9 item 39 b). With one group the values are today's.
     */
    @Override public io.github.hidemas_suzuki_aka_ziek.distributak.core.SyncSpill openSpill(LanGroup group,int share){
        return new ColdFileStore(new File(directory,"sync-cache"),envelope,group.groupId,group.id(),GroupBudget.spillBytes(share),GroupBudget.spillFiles(share));
    }
    public ExternalMarks loadExternal(LanGroup group)throws Exception{return externalStorage().load(group);}
    public void saveExternal(LanGroup group,ExternalMarks marks)throws Exception{externalStorage().save(group,marks);}
    public SyncState loadSync(LanGroup group)throws Exception{return syncStorage().load(group,()->save(group));}
    public void saveSync(LanGroup group,SyncState snapshot)throws Exception{syncStorage().save(group,snapshot);}
    public byte[] loadSyncEncoded(LanGroup group)throws Exception{return syncStorage().readEncoded(group);}
    public void saveSyncEncoded(LanGroup group,SyncState snapshot,byte[] encoded)throws Exception{syncStorage().saveEncoded(group,snapshot,encoded);}
    public LanRuntime.Pending stage(LanGroup group)throws Exception {
        if(group.port!=port)throw new SecurityException("ポートの記録が違います");
        return groups.stage(group,new Target(joining),()->read(joining,StateEnvelope.MAX_BYTES),()->delete(joining));
    }
    public void acceptJoined(java.util.concurrent.Future<?> future,LanRuntime.Pending staged)throws Exception {
        try {
            StoreRecovery.acceptJoined(future,newStateTarget(),()->{
                if(staged==null)throw new SecurityException("加入の保存がありません");staged.commit();
            },()->delete(completed));
            erased=false;
        }catch(Exception e){erased=exists(completed);throw e;}
    }
    public void acceptRejoined(java.util.concurrent.Future<?> future,LanGroup previous,LanGroup candidate,LanRuntime.Pending staged)throws Exception {
        if(erased||erasing()||!exists(state))throw new SecurityException("入り直しの保存がありません");
        groups.acceptRejoined(previous,candidate,future,staged);
    }
    /**
     * もう片方のグループの枠が、このポートを使っているか（04 §8.4・9 章の 39 c）。設定を素で読むだけ。
     * <p>
     * Whether the other group's slot uses this port (04 §8.4, chapter 9 item 39 c). The settings are only read raw.
     */
    @Override public boolean portTaken(int value){return LanSupport.otherPorts(root,slot.index).contains(value);}
    /**
     * この枠の position.bin を読む（04 §8.4・9 章の 43）。無ければ送る、読めなければ送らない。
     * <p>
     * Reads this slot's position.bin (04 §8.4, chapter 9 item 43). Missing means send; unreadable means do not send.
     */
    @Override public PositionChoice.Reading loadPosition(){return PositionChoice.load(positionBlob());}
    /**
     * この枠の position.bin に書く。制御の作業スレッドで呼ぶので、消去・枠を外すのと重ならない（枠のディレクトリを作り直さない）。
     * <p>
     * Writes this slot's position.bin. It is called on the controller's worker, so it never overlaps erasing or removing the slot (the slot directory is never recreated).
     */
    @Override public void savePosition(boolean send)throws Exception{PositionChoice.save(positionBlob(),send);}
    private PositionChoice.Blob positionBlob(){
        return new PositionChoice.Blob(){
            public boolean exists(){return AndroidStateStore.exists(position);}
            public byte[] read()throws Exception{return AndroidStateStore.read(position,PositionChoice.MAX_BYTES);}
            public void write(byte[] bytes)throws Exception{StateEnvelope.writeAtomic(bytes,new Target(position));}
        };
    }
    public void setPort(int next,LanGroup group)throws Exception {
        LanSupport.port(next,new SecureRandom());
        int previous=port;
        if(group!=null) {
            group.port=next;
            try{groups.save(group);}catch(Exception e){group.port=previous;throw e;}
            port=next;
        }else writeSettings(next,false);
    }
}
