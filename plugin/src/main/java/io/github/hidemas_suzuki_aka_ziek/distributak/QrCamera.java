// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.*;
import android.hardware.camera2.*;
import android.hardware.display.DisplayManager;
import android.media.ImageReader;
import android.os.*;
import android.util.Size;
import android.view.*;
import java.nio.ByteBuffer;
import java.util.*;
import java.util.function.Consumer;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;

/**
 * 画像を保存せず、Y平面だけをQRの解析へ渡す。読んだ文字列はカメラのスレッドで parser にだけ渡し、種類ごとの値にしてから渡す（04 §5.2・§8.1）。
 * <p>
 * Passes only the Y plane to QR parsing without saving images. The read string goes only to the parser on the camera thread and is handed on as a value of one kind (04 §5.2, §8.1).
 *
 * @param <T> 読んだ値の型。The type of the value read.
 */
final class QrCamera<T> implements AutoCloseable {
    private final Context context;
    private final TextureView preview;
    private final Consumer<T> found;
    private final InvitationQr.Parser<T> parser;
    private final Consumer<T> discard;
    private final String unreadable;
    private final Consumer<String> status;
    private final HandlerThread thread=new HandlerThread("distributak-camera");
    private final Handler handler;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final DisplayManager displays;
    private boolean displayRegistered;
    private volatile CameraGeometry.Resolution resolution;
    private volatile int sensorOrientation;
    private int focusMode=-1;
    private final DisplayManager.DisplayListener displayListener=new DisplayManager.DisplayListener(){
        public void onDisplayAdded(int id){}
        public void onDisplayRemoved(int id){}
        public void onDisplayChanged(int id){var display=preview.getDisplay();if(display!=null&&display.getDisplayId()==id)transform();}
    };
    private volatile boolean closed;
    // 以下の資源はcameraのhandlerだけで読み書きする。
    private CameraDevice device;
    private CameraCaptureSession session;
    private ImageReader reader;
    private Surface surface;
    private SurfaceTexture texture;
    private boolean opening;
    /**
     * 招待を読むカメラ。
     * <p>
     * A camera that reads invitations.
     *
     * @param context 画面の文脈。The screen context.
     * @param preview 映像の表示。The preview view.
     * @param found 読んだ招待を受ける口。Receives the invitation that was read.
     * @param status 状態の文を受ける口。Receives status texts.
     * @return カメラ。The camera.
     */
    static QrCamera<Invitation> invitations(Context context,TextureView preview,Consumer<Invitation> found,Consumer<String> status){
        return new QrCamera<>(context,preview,InvitationQr::parse,found,Invitation::close,"招待を読み取れません。QRを画面の中央に合わせてください",status);
    }
    /**
     * 管理者の鍵の控えを読むカメラ（04 §8.1）。画像のファイルからは読まない。
     * <p>
     * A camera that reads administrator key backups (04 §8.1). It does not read image files.
     *
     * @param context 画面の文脈。The screen context.
     * @param preview 映像の表示。The preview view.
     * @param found 読んだ控えを受ける口。受けた側が閉じる。Receives the backup that was read; the receiver closes it.
     * @param status 状態の文を受ける口。Receives status texts.
     * @return カメラ。The camera.
     */
    static QrCamera<AdminKeyBackup> backups(Context context,TextureView preview,Consumer<AdminKeyBackup> found,Consumer<String> status){
        return new QrCamera<>(context,preview,InvitationQr::parseBackup,found,AdminKeyBackup::close,"控えを読み取れません。QRを画面の中央に合わせてください",status);
    }
    /**
     * メンバーを探す QR を読むカメラ（04 §5.2）。画像のファイルからは読まない。秘密は入らないので、捨てるときに消すものはない。
     * <p>
     * A camera that reads peer discovery QR codes (04 §5.2). It does not read image files. They hold no secret, so nothing needs wiping when discarded.
     *
     * @param context 画面の文脈。The screen context.
     * @param preview 映像の表示。The preview view.
     * @param found 読んだ値を受ける口。Receives the values read.
     * @param status 状態の文を受ける口。Receives status texts.
     * @return カメラ。The camera.
     */
    static QrCamera<PeerContact> peers(Context context,TextureView preview,Consumer<PeerContact> found,Consumer<String> status){
        return new QrCamera<>(context,preview,InvitationQr::parsePeer,found,value->{},"メンバーの QR を読み取れません。QRを画面の中央に合わせてください",status);
    }
    private QrCamera(Context context,TextureView preview,InvitationQr.Parser<T> parser,Consumer<T> found,Consumer<T> discard,String unreadable,Consumer<String> status) {
        this.context=context;this.preview=preview;this.found=found;this.status=status;
        this.parser=parser;this.discard=discard;this.unreadable=unreadable;
        displays=(DisplayManager)context.getSystemService(Context.DISPLAY_SERVICE);
        thread.start();handler=new Handler(thread.getLooper());
        try {
        if(displays!=null)try{displays.registerDisplayListener(displayListener,main);displayRegistered=true;}catch(RuntimeException unavailable){fail();}
        preview.setSurfaceTextureListener(new TextureView.SurfaceTextureListener(){
            public void onSurfaceTextureAvailable(SurfaceTexture texture,int width,int height){handler.post(()->open(texture));}
            public void onSurfaceTextureSizeChanged(SurfaceTexture texture,int width,int height){transform();}
            public boolean onSurfaceTextureDestroyed(SurfaceTexture texture){close();return true;}
            public void onSurfaceTextureUpdated(SurfaceTexture texture){}
        });
        if(preview.isAvailable())handler.post(()->open(preview.getSurfaceTexture()));
        }catch(RuntimeException e){close();throw e;}
    }
    @SuppressLint("MissingPermission") // ホストActivityの許可をLanScreenで確認してからだけ作る。
    private void open(SurfaceTexture texture) {
        if(closed||texture==null||reader!=null)return;
        try {
            CameraManager manager=(CameraManager)context.getSystemService(Context.CAMERA_SERVICE);
            if(manager==null)throw new IllegalStateException();String selected=null;
            for(String id:manager.getCameraIdList()) {
                Integer facing=manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
                if(facing!=null&&facing==CameraCharacteristics.LENS_FACING_BACK){selected=id;break;}
            }
            if(selected==null)throw new IllegalStateException();
            var characteristics=manager.getCameraCharacteristics(selected);
            Integer sensor=characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION);if(sensor==null)throw new IllegalStateException();
            sensorOrientation=sensor;
            int[] af=characteristics.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
            if(af!=null){
                for(int mode:af)if(mode==CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)focusMode=mode;
                for(int mode:af)if(mode==CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO)focusMode=mode;
            }
            var config=characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if(config==null)throw new IllegalStateException();
            Size[] yuv=config.getOutputSizes(ImageFormat.YUV_420_888),textures=config.getOutputSizes(SurfaceTexture.class);
            if(yuv==null||textures==null)throw new IllegalStateException();
            List<CameraGeometry.Resolution> yuvSizes=new ArrayList<>(),textureSizes=new ArrayList<>();
            for(Size size:yuv)yuvSizes.add(new CameraGeometry.Resolution(size.getWidth(),size.getHeight()));
            for(Size size:textures)textureSizes.add(new CameraGeometry.Resolution(size.getWidth(),size.getHeight()));
            var size=CameraGeometry.choose(yuvSizes,textureSizes);resolution=size;
            this.texture=texture;texture.setDefaultBufferSize(size.width(),size.height());surface=new Surface(texture);
            main.post(this::transform);
            reader=ImageReader.newInstance(size.width(),size.height(),ImageFormat.YUV_420_888,2);
            reader.setOnImageAvailableListener(images->read(images),handler);
            opening=true;
            manager.openCamera(selected,new CameraDevice.StateCallback(){
                public void onOpened(CameraDevice camera){opening=false;if(closed){camera.close();cleanup();return;}device=camera;capture();}
                public void onDisconnected(CameraDevice camera){opening=false;camera.close();if(closed)cleanup();else fail();}
                public void onError(CameraDevice camera,int error){opening=false;camera.close();if(closed)cleanup();else fail();}
            },handler);
        }catch(Exception e){opening=false;fail();}
    }
    @SuppressWarnings("deprecation") // API23の公開Camera2 API。
    private void capture() {
        try {
            device.createCaptureSession(Arrays.asList(surface,reader.getSurface()),new CameraCaptureSession.StateCallback(){
                public void onConfigured(CameraCaptureSession configured) {
                    if(closed){configured.close();return;}session=configured;
                    try {
                        var request=device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                        request.addTarget(surface);request.addTarget(reader.getSurface());
                        if(focusMode>=0)request.set(CaptureRequest.CONTROL_AF_MODE,focusMode);
                        configured.setRepeatingRequest(request.build(),null,handler);
                    }catch(Exception e){fail();}
                }
                public void onConfigureFailed(CameraCaptureSession configured){configured.close();fail();}
            },handler);
        }catch(Exception e){fail();}
    }
    private void read(ImageReader images) {
        byte[] luminance=null;
        try(android.media.Image image=images.acquireLatestImage()) {
            if(image==null||closed)return;
            int width=image.getWidth(),height=image.getHeight();var plane=image.getPlanes()[0];
            luminance=CameraGeometry.luminance(plane.getBuffer(),width,height,plane.getRowStride(),plane.getPixelStride());
            try {
                T value=InvitationQr.decode(luminance,width,height,parser);
                if(closed){discard.accept(value);return;}
                close();found.accept(value);
            }catch(Exception invalid){status.accept(unreadable);}
        }catch(RuntimeException invalid){if(!closed)fail();}
        finally{Crypto.wipe(luminance);}
    }
    /** TextureViewの操作はmainで行う。映像と解析は同じバッファの大きさを使う。 */
    private void transform(){
        if(closed||resolution==null||preview.getWidth()==0||preview.getHeight()==0)return;
        var display=preview.getDisplay();if(display==null)return;
        var size=resolution;
        try {
            var calculated=CameraGeometry.preview(size.width(),size.height(),preview.getWidth(),preview.getHeight(),sensorOrientation,display.getRotation()*90);
            Matrix matrix=new Matrix();matrix.setValues(calculated.texture());preview.setTransform(matrix);
        }catch(RuntimeException invalid){fail();}
    }
    private void fail(){if(!closed){status.accept("カメラを開けません。ほかのカメラ画面を閉じてやり直してください");close();}}
    @Override public void close() {
        if(closed)return;closed=true;
        main.post(()->{if(displayRegistered){displayRegistered=false;SensitiveImage.attempt(()->displays.unregisterDisplayListener(displayListener));}});
        handler.post(this::cleanup);
    }
    private void cleanup(){
            if(session!=null){session.close();session=null;}
            if(device!=null){device.close();device=null;}
            if(reader!=null){reader.close();reader=null;}
            if(surface!=null){surface.release();surface=null;}
            texture=null;
            // openCameraの返事が来るまではcallbackを受けられるようにする。
            if(!opening)thread.quitSafely();
    }
}
