// SPDX-License-Identifier: GPL-3.0-only
package io.github.hidemas_suzuki_aka_ziek.distributak;

import com.google.zxing.*;
import com.google.zxing.common.*;
import com.google.zxing.qrcode.*;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import java.net.*;
import java.util.*;
import io.github.hidemas_suzuki_aka_ziek.distributak.core.*;

final class InvitationQr {
    private InvitationQr(){}
    /**
     * 読んだ文字列を種類ごとの値にする口。断るときは例外を投げる（文に中身を入れない）。
     * <p>
     * Turns a read string into the value of one kind. It throws to reject (without the content in the message).
     *
     * @param <T> 読んだ値の型。The type of the value read.
     */
    interface Parser<T> {T parse(String text)throws Exception;}
    static byte[] encode(Invitation invitation,int size)throws WriterException {
        return encodeText(InvitationUrl.encode(invitation),size);
    }
    /**
     * 文字列を QR の画素（0 が黒、255 が白）にする。招待・控え・peer で同じ作り方にする（04 §5.2）。
     * <p>
     * Turns a string into QR pixels (0 is black, 255 is white). Invitations, backups and peer codes are made the same way (04 §5.2).
     *
     * @param text QR に入れる文字列。The string to put in the QR code.
     * @param size 画像の一辺。The side of the image.
     * @return 画素。The pixels.
     * @throws WriterException 作れないとき。When it cannot be made.
     */
    static byte[] encodeText(String text,int size)throws WriterException {
        BitMatrix bits=new QRCodeWriter().encode(text,BarcodeFormat.QR_CODE,size,size,
                Map.of(EncodeHintType.ERROR_CORRECTION,ErrorCorrectionLevel.M,EncodeHintType.MARGIN,4));
        size=bits.getWidth();
        byte[] image=new byte[size*size];
        try {for(int y=0;y<size;y++)for(int x=0;x<size;x++)image[y*size+x]=(byte)(bits.get(x,y)?0:255);return image;}
        finally {bits.clear();}
    }
    static Invitation decode(byte[] luminance,int width,int height)throws Exception {return decode(luminance,width,height,InvitationQr::parse);}
    /**
     * 画素から QR を探して読み、parser で種類ごとの値にする。読んだ文字列は parser にだけ渡す。
     * <p>
     * Finds and reads a QR code in the pixels and turns it into a value of one kind with the parser. The read string is passed only to the parser.
     *
     * @param <T> 読んだ値の型。The type of the value read.
     * @param luminance 輝度の画素。The luminance pixels.
     * @param width 幅。The width.
     * @param height 高さ。The height.
     * @param parser 種類ごとの読み方。The parser for one kind.
     * @return 読んだ値。The value read.
     * @throws Exception 読めないか、断ったとき。When it cannot be read or is rejected.
     */
    static <T> T decode(byte[] luminance,int width,int height,Parser<T> parser)throws Exception {
        if(width<=0 || height<=0 || (long)width*height!=luminance.length || luminance.length>4096*4096)
            throw new IllegalArgumentException("画像の長さが違います");
        byte[] view=luminance;int viewWidth=width,viewHeight=height;
        QRCodeReader reader=new QRCodeReader();ReaderException last=NotFoundException.getNotFoundInstance();
        try {
            // 通常の検出に失敗したときだけ走査の向きを変える。PURE_BARCODEは使わない。
            for(int turn=0;turn<4;turn++) {
                var source=new PlanarYUVLuminanceSource(view,viewWidth,viewHeight,0,0,viewWidth,viewHeight,false);
                try{return parser.parse(reader.decode(new BinaryBitmap(new HybridBinarizer(source)),
                        Collections.singletonMap(DecodeHintType.TRY_HARDER,Boolean.TRUE)).getText());}
                catch(ReaderException invalid){last=invalid;}
                finally{reader.reset();}
                if(turn<3){
                    byte[] rotated=new byte[view.length];
                    for(int y=0;y<viewHeight;y++)for(int x=0;x<viewWidth;x++)rotated[x*viewHeight+viewHeight-1-y]=view[y*viewWidth+x];
                    if(view!=luminance)Crypto.wipe(view);view=rotated;
                    int previous=viewWidth;viewWidth=viewHeight;viewHeight=previous;
                }
            }
            throw last;
        }finally{if(view!=luminance)Crypto.wipe(view);}
    }
    static Invitation parse(String text)throws Exception {
        if(text==null || text.length()>1024)throw new IllegalArgumentException("招待の長さが違います");
        Invitation invitation=InvitationUrl.decode(text);
        try {
            InetAddress address=InetAddress.getByAddress(invitation.adminAddress());
            if(LanSupport.selectIpv4(Collections.singletonList(address))==null)
                throw new SecurityException("招待はWi-FiのIPv4だけです");
            return invitation;
        } catch(Exception e) {invitation.close();throw e;}
    }
    /**
     * 管理者の鍵の控え（{@code distributak://admin-key#...}）だけを読む（04 §8.1）。招待・peer などほかの種類は断る。断る文に中身を入れない。
     * <p>
     * Reads only an administrator key backup ({@code distributak://admin-key#...}, 04 §8.1). Other kinds such as invitations and peer codes are rejected. Rejection messages contain no content.
     *
     * @param text 読んだ文字列。The string that was read.
     * @return 読んだ控え。使い終わったら閉じる。The backup that was read. Close it when done.
     */
    static AdminKeyBackup parseBackup(String text) {
        if(text==null||text.length()>AdminKeyBackup.MAX_URL_LENGTH)throw new IllegalArgumentException("管理者の鍵の控えの長さが違います");
        return AdminKeyBackup.decode(text);
    }
    /**
     * メンバーを探す QR（{@code distributak://peer#...}）だけを読む（04 §5.2）。招待・控えなどほかの種類は断る。断る文に中身を入れない。
     * 読んだ値は手がかりにだけ使い、相手は握手と証明書で確かめる。
     * <p>
     * Reads only a peer discovery QR code ({@code distributak://peer#...}, 04 §5.2). Other kinds such as invitations and backups are rejected. Rejection messages contain no content.
     * The values read are used only as hints; the peer is checked by the handshake and its certificate.
     *
     * @param text 読んだ文字列。The string that was read.
     * @return 読んだ値。The values read.
     */
    static PeerContact parsePeer(String text) {
        if(text==null||text.length()>PeerContact.MAX_URL_LENGTH)throw new IllegalArgumentException("メンバーの QR コードの長さが違います");
        return PeerContact.decode(text);
    }
}
