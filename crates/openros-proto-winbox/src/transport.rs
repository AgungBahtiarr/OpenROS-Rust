//! AES-128-CBC + HMAC-SHA1 encrypted WinBox M2 transport framing.
//!
//! Matches real MikroTik WinBox 3/4 wire framing (`openros-winbox`):
//! - MAC-then-Encrypt: `mac = HMAC-SHA1(hmac_key, msg)` (20 bytes)
//! - Custom WinBox padding: `pad_byte = 0x0F - ((msg.len() + 20) % 16)`, repeated `pad_byte + 1` times
//! - AES-128-CBC with random 16-byte IV
//! - Payload header: `[ct_len: u16 BE][iv: 16][ct]`
//! - Chunked wire framing: `[chunk_len: u8][tag: 0x06 first / 0xFF continuation][chunk_bytes]` (max 255 bytes/chunk)

use aes::Aes128;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha1 = Hmac<Sha1>;

/// Encrypt a plaintext M2 message into a WinBox payload (`[ct_len:2][iv:16][ct]`).
pub fn encrypt_frame(
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut mac = HmacSha1::new_from_slice(hmac_key).unwrap();
    mac.update(plaintext);
    let tag = mac.finalize().into_bytes();

    let pad_byte = (0x0F - ((plaintext.len() + tag.len()) % 16)) as u8;
    let pad_len = pad_byte as usize + 1;
    let total_len = plaintext.len() + tag.len() + pad_len;

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(plaintext);
    buf.extend_from_slice(&tag);
    buf.resize(total_len, pad_byte);

    let ct_len = Aes128CbcEnc::new(aes_key.into(), iv.into())
        .encrypt_padded_mut::<NoPadding>(&mut buf, total_len)
        .expect("buffer is exact multiple of 16")
        .len();
    buf.truncate(ct_len);

    let mut payload = Vec::with_capacity(2 + 16 + ct_len);
    payload.extend_from_slice(&(ct_len as u16).to_be_bytes());
    payload.extend_from_slice(iv);
    payload.extend_from_slice(&buf);
    payload
}

/// Chunk an encrypted WinBox payload into wire frames (`0x06` start, `0xFF` continuation).
pub fn chunk_wire_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + (payload.len() / 255 + 1) * 2);
    let mut idx = 0usize;
    let mut first = true;
    loop {
        let end = (idx + 255).min(payload.len());
        let chunk = &payload[idx..end];
        let tag = if first { 0x06u8 } else { 0xFFu8 };
        first = false;
        out.push(chunk.len() as u8);
        out.push(tag);
        out.extend_from_slice(chunk);
        idx = end;
        if chunk.len() < 255 {
            break;
        }
    }
    out
}

/// Encrypt a plaintext M2 message directly to chunked WinBox wire bytes.
pub fn encrypt_wire(
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let payload = encrypt_frame(aes_key, hmac_key, iv, plaintext);
    chunk_wire_payload(&payload)
}

/// Decrypt an assembled WinBox payload (`[ct_len:2][iv:16][ct]`) and verify HMAC-SHA1.
pub fn decrypt_frame(
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() < 2 + 16 + 16 {
        return Err("encrypted WinBox frame too short".into());
    }
    let enc_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if enc_len != payload.len() - 18 || enc_len == 0 || !enc_len.is_multiple_of(16) {
        return Err("invalid encrypted WinBox ciphertext length".into());
    }
    let iv = &payload[2..18];
    let mut buf = payload[18..18 + enc_len].to_vec();

    let dec = Aes128CbcDec::new(aes_key.into(), iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| "WinBox AES-128-CBC decrypt error".to_string())?;

    let last = *dec.last().ok_or("empty decrypted payload")?;
    let pad_len = if last == 0 { 1 } else { last as usize + 1 };
    if pad_len > 16 || pad_len > dec.len() || !dec[dec.len() - pad_len..].iter().all(|&b| b == last)
    {
        return Err("WinBox custom padding error".into());
    }
    let unpadded = &dec[..dec.len() - pad_len];
    if unpadded.len() < 20 {
        return Err("WinBox payload shorter than HMAC".into());
    }
    let (msg, tag) = unpadded.split_at(unpadded.len() - 20);
    let mut mac = HmacSha1::new_from_slice(hmac_key).unwrap();
    mac.update(msg);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(tag)) {
        return Err("WinBox HMAC verification failed".into());
    }
    Ok(msg.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecsrp5::gen_stream_keys;

    #[test]
    fn aes_cbc_hmac_roundtrip_and_tamper_detection() {
        let keys = gen_stream_keys(true, &[0x99u8; 32]);
        let iv = [0x12u8; 16];
        let pt = b"M2\x01\x00\xff\x00";
        let mut enc = encrypt_frame(&keys.tx_aes, &keys.tx_hmac, &iv, pt);
        let dec = decrypt_frame(&keys.tx_aes, &keys.tx_hmac, &enc).unwrap();
        assert_eq!(dec, pt);

        // Tamper one ciphertext byte -> padding or HMAC must fail
        enc[20] ^= 0x01;
        assert!(decrypt_frame(&keys.tx_aes, &keys.tx_hmac, &enc).is_err());
    }

    #[test]
    fn wire_chunking_splits_large_payloads_with_0x06_and_0xff_tags() {
        let payload = vec![0xABu8; 600];
        let wire = chunk_wire_payload(&payload);
        assert_eq!(wire[0], 0xFF);
        assert_eq!(wire[1], 0x06);
        assert_eq!(wire[2 + 255], 0xFF);
        assert_eq!(wire[2 + 255 + 1], 0xFF);
        assert_eq!(wire[2 + 255 + 2 + 255], 90);
        assert_eq!(wire[2 + 255 + 2 + 255 + 1], 0xFF);
    }
}
