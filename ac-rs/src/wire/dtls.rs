//! The DTLS 1.0 server the APs connect to.
//!
//! The TL-7AP5100HC speaks DTLS 1.0 with `TLS_RSA_WITH_AES_256_CBC_SHA` and
//! nothing else, and it insists on the stateless cookie exchange: a
//! ClientHello without a cookie is answered by a HelloVerifyRequest, and only
//! the second ClientHello opens the handshake. The record layer, the handshake
//! messages and the TLS 1.0 PRF are implemented here, so the controller needs no
//! TLS library and no OpenSSL state machine - the only things borrowed from
//! OpenSSL are the RSA private-key operation and AES-CBC (see `crypto`).
//!
//! Ported from `openac_research/dtls.py`, which is proven against the hardware.
//! The one behaviour worth knowing before reading: a whole flight comes back as
//! a list of records and the caller must put them in **one** datagram. Sent one
//! record per datagram, the AP answers with a warning alert and drops the
//! handshake.

#![allow(dead_code)]

use super::crypto::{self, Identity, BLOCK, MAC_SIZE};
use openssl::hash::MessageDigest;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;

pub const VERSION_10: [u8; 2] = [0xfe, 0xff];
pub const VERSION_12: [u8; 2] = [0xfe, 0xfd];

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION: u8 = 23;

const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_HELLO_VERIFY_REQUEST: u8 = 3;
const HANDSHAKE_CERTIFICATE: u8 = 11;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 16;
const HANDSHAKE_FINISHED: u8 = 20;

pub const CIPHER_RSA_AES_256_CBC_SHA: u16 = 0x0035;
const KEY_BYTES: usize = 32;
const HANDSHAKE_HEADER: usize = 12;
const RECORD_HEADER: usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    AwaitClientHello,
    AwaitClientFinished,
    Established,
    Failed,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::AwaitClientHello => "等待 ClientHello",
            State::AwaitClientFinished => "等待客户端完成",
            State::Established => "已建立",
            State::Failed => "失败",
        }
    }
}

/// One direction of the AES-256-CBC-SHA record protection.
struct CipherState {
    key: Vec<u8>,
    mac_key: Vec<u8>,
}

fn mac_input(epoch: u16, sequence: u64, content_type: u8, version: &[u8; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes()[2..]);
    out.push(content_type);
    out.extend_from_slice(version);
    out
}

impl CipherState {
    fn seal(
        &self,
        content_type: u8,
        epoch: u16,
        sequence: u64,
        plaintext: &[u8],
        version: &[u8; 2],
        iv: &[u8],
    ) -> Vec<u8> {
        let mut input = mac_input(epoch, sequence, content_type, version);
        input.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
        input.extend_from_slice(plaintext);
        let mac = crypto::hmac(MessageDigest::sha1(), &self.mac_key, &input);
        let mut inner = plaintext.to_vec();
        inner.extend_from_slice(&mac);
        // TLS 1.0 padding: `padding` bytes each carrying the value `padding`,
        // where the last byte is the count and one padding byte is mandatory.
        let padding = BLOCK - (inner.len() + 1) % BLOCK;
        inner.extend(std::iter::repeat(padding as u8).take(padding + 1));
        let mut out = iv.to_vec();
        out.extend(crypto::aes_cbc_encrypt(&self.key, iv, &inner));
        out
    }

    fn open(
        &self,
        content_type: u8,
        epoch: u16,
        sequence: u64,
        fragment: &[u8],
        version: &[u8; 2],
    ) -> Result<Vec<u8>, String> {
        if fragment.len() < BLOCK * 2 {
            return Err("加密记录太短".to_string());
        }
        let (iv, ciphertext) = fragment.split_at(BLOCK);
        if ciphertext.len() % BLOCK != 0 {
            return Err("密文不是整块".to_string());
        }
        let mut inner = crypto::aes_cbc_decrypt(&self.key, iv, ciphertext);
        let padding = *inner.last().ok_or("空记录")? as usize;
        if padding + 1 > inner.len() {
            return Err("填充长度非法".to_string());
        }
        inner.truncate(inner.len() - 1 - padding);
        if inner.len() < MAC_SIZE {
            return Err("记录比 MAC 还短".to_string());
        }
        let plain = inner[..inner.len() - MAC_SIZE].to_vec();
        let mac = &inner[inner.len() - MAC_SIZE..];
        let mut input = mac_input(epoch, sequence, content_type, version);
        input.extend_from_slice(&(plain.len() as u16).to_be_bytes());
        input.extend_from_slice(&plain);
        let expected = crypto::hmac(MessageDigest::sha1(), &self.mac_key, &input);
        if mac != expected.as_slice() {
            return Err("记录 MAC 不匹配".to_string());
        }
        Ok(plain)
    }
}

fn random_bytes(count: usize) -> Vec<u8> {
    let mut out = vec![0u8; count];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut out).is_ok() {
            return out;
        }
    }
    panic!("无法从 /dev/urandom 取随机数");
}

struct ClientHello {
    version: [u8; 2],
    random: Vec<u8>,
    cookie: Vec<u8>,
    cipher_suites: Vec<u16>,
}

pub(super) fn starts_handshake(data: &[u8]) -> bool {
    data.len() >= RECORD_HEADER + HANDSHAKE_HEADER
        && data[0] == CONTENT_HANDSHAKE
        && data[3..5] == [0, 0]
        && data[RECORD_HEADER] == HANDSHAKE_CLIENT_HELLO
}

fn parse_client_hello(body: &[u8]) -> Result<ClientHello, String> {
    if body.len() < 34 {
        return Err("ClientHello 太短".to_string());
    }
    let version = [body[0], body[1]];
    let random = body[2..34].to_vec();
    let mut at = 34;
    let session_length = *body.get(at).ok_or("ClientHello 被截断")? as usize;
    at += 1 + session_length;
    if at > body.len() {
        return Err("ClientHello 的 session id 越界".to_string());
    }
    let cookie_length = *body.get(at).ok_or("ClientHello 缺少 cookie")? as usize;
    let cookie = body
        .get(at + 1..at + 1 + cookie_length)
        .ok_or("cookie 越界")?
        .to_vec();
    at += 1 + cookie_length;
    if at + 2 > body.len() {
        return Err("ClientHello 缺少加密套件列表".to_string());
    }
    let suite_length = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 2;
    let mut cipher_suites = Vec::new();
    let mut cursor = at;
    while cursor + 1 < at + suite_length && cursor + 1 < body.len() {
        cipher_suites.push(u16::from_be_bytes([body[cursor], body[cursor + 1]]));
        cursor += 2;
    }
    Ok(ClientHello { version, random, cookie, cipher_suites })
}

fn encode_record(
    content_type: u8,
    epoch: u16,
    sequence: u64,
    fragment: &[u8],
    version: &[u8; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_HEADER + fragment.len());
    out.push(content_type);
    out.extend_from_slice(version);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes()[2..]);
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

fn encode_handshake(kind: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDSHAKE_HEADER + body.len());
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

struct Handshake {
    kind: u8,
    message_seq: u16,
    body: Vec<u8>,
}

fn decode_handshake(fragment: &[u8]) -> Result<Handshake, String> {
    if fragment.len() < HANDSHAKE_HEADER {
        return Err("DTLS 握手消息被截断".to_string());
    }
    let kind = fragment[0];
    let length = u32::from_be_bytes([0, fragment[1], fragment[2], fragment[3]]) as usize;
    let message_seq = u16::from_be_bytes([fragment[4], fragment[5]]);
    let offset = u32::from_be_bytes([0, fragment[6], fragment[7], fragment[8]]) as usize;
    let fragment_length = u32::from_be_bytes([0, fragment[9], fragment[10], fragment[11]]) as usize;
    let body = fragment
        .get(HANDSHAKE_HEADER..HANDSHAKE_HEADER + fragment_length)
        .ok_or("握手消息体被截断")?
        .to_vec();
    if offset != 0 || fragment_length != length {
        return Err("不支持分片的 DTLS 握手消息".to_string());
    }
    Ok(Handshake { kind, message_seq, body })
}

/// One session with one AP.
pub struct Session {
    identity: Arc<Identity>,
    pub state: State,
    version: [u8; 2],
    server_random: Vec<u8>,
    client_random: Vec<u8>,
    session_id: Vec<u8>,
    cookie: Vec<u8>,
    transcript: Vec<u8>,
    server_seq: u16,
    master_secret: Option<Vec<u8>>,
    read_cipher: Option<CipherState>,
    write_cipher: Option<CipherState>,
    send_sequences: HashMap<u16, u64>,
    seen: HashSet<(u8, u16)>,
    /// What the AP said, one entry per record, for the caller to decode.
    pub application_data: Vec<Vec<u8>>,
    last_flight: Vec<Vec<u8>>,
    pub error: Option<String>,
    pub handshakes: u32,
}

impl Session {
    pub fn new(identity: Arc<Identity>) -> Session {
        Session {
            identity,
            state: State::AwaitClientHello,
            version: VERSION_10,
            server_random: random_bytes(32),
            client_random: Vec::new(),
            session_id: Vec::new(),
            cookie: Vec::new(),
            transcript: Vec::new(),
            server_seq: 0,
            master_secret: None,
            read_cipher: None,
            write_cipher: None,
            send_sequences: HashMap::new(),
            seen: HashSet::new(),
            application_data: Vec::new(),
            last_flight: Vec::new(),
            error: None,
            handshakes: 0,
        }
    }

    pub fn established(&self) -> bool {
        self.state == State::Established
    }

    pub fn take_application(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.application_data)
    }

    /// Feed one UDP datagram: a whole flight, possibly several records.
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> Vec<Vec<u8>> {
        let mut responses = Vec::new();
        let mut at = 0;
        while at + RECORD_HEADER <= datagram.len() {
            let length = u16::from_be_bytes([datagram[at + 11], datagram[at + 12]]) as usize;
            let end = at + RECORD_HEADER + length;
            if end > datagram.len() {
                self.fail("记录长度超出数据报");
                break;
            }
            responses.extend(self.feed(&datagram[at..end]));
            if self.state == State::Failed {
                break;
            }
            at = end;
        }
        responses
    }

    /// Encrypt one application payload; the caller sends each record on its own.
    pub fn send_application(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
        if self.state != State::Established {
            return Vec::new();
        }
        vec![self.record(CONTENT_APPLICATION, payload)]
    }

    /// A `close_notify`, so the AP tears the session down now instead of
    /// retransmitting into it until its own timer runs out. Encrypted once the
    /// handshake is done, plaintext before it.
    pub fn close_notify(&mut self) -> Option<Vec<u8>> {
        if self.state == State::Established || self.write_cipher.is_some() {
            return Some(self.record(CONTENT_ALERT, &[1, 0]));
        }
        None
    }
}

/// A plaintext `close_notify` for a peer whose session this process no longer
/// has: the AP is still sending inside a session nobody holds, and left alone
/// it keeps doing that until its own retransmission timer expires — which is
/// what made a restart cost minutes of downtime.
pub fn unknown_session_alert() -> Vec<u8> {
    // Warning level, close_notify: "this session is over, start again".
    encode_record(CONTENT_ALERT, 0, 0, &[1, 0], &[0xFE, 0xFF])
}

impl Session {
    fn fail(&mut self, reason: &str) {
        self.state = State::Failed;
        self.error = Some(reason.to_string());
    }

    fn record(&mut self, content_type: u8, fragment: &[u8]) -> Vec<u8> {
        if content_type == CONTENT_CHANGE_CIPHER_SPEC || self.write_cipher.is_none() {
            let sequence = self.next_sequence(0);
            return encode_record(content_type, 0, sequence, fragment, &self.version);
        }
        let sequence = self.next_sequence(1);
        let iv = random_bytes(BLOCK);
        let cipher = self.write_cipher.as_ref().expect("写方向已就绪");
        let sealed = cipher.seal(content_type, 1, sequence, fragment, &self.version, &iv);
        encode_record(content_type, 1, sequence, &sealed, &self.version)
    }

    fn next_sequence(&mut self, epoch: u16) -> u64 {
        let sequence = *self.send_sequences.entry(epoch).or_insert(0);
        self.send_sequences.insert(epoch, sequence + 1);
        sequence
    }

    fn flight(&mut self, messages: &[Vec<u8>]) -> Vec<Vec<u8>> {
        for message in messages {
            self.transcript.extend_from_slice(message);
        }
        messages
            .iter()
            .map(|message| self.record(CONTENT_HANDSHAKE, message))
            .collect()
    }

    fn feed(&mut self, record: &[u8]) -> Vec<Vec<u8>> {
        if record.len() < RECORD_HEADER {
            self.fail("DTLS 记录被截断");
            return Vec::new();
        }
        let content_type = record[0];
        let version = [record[1], record[2]];
        let epoch = u16::from_be_bytes([record[3], record[4]]);
        let sequence = {
            let mut raw = [0u8; 8];
            raw[2..].copy_from_slice(&record[5..11]);
            u64::from_be_bytes(raw)
        };
        let length = u16::from_be_bytes([record[11], record[12]]) as usize;
        let Some(body) = record.get(RECORD_HEADER..RECORD_HEADER + length) else {
            self.fail("DTLS 记录体被截断");
            return Vec::new();
        };
        // A delayed datagram from a previous association must not replace
        // the negotiated version or reset the handshake on this UDP tuple.
        if epoch == 0 && (self.established() || content_type == CONTENT_APPLICATION) {
            return Vec::new();
        }
        let plain;
        let fragment = if epoch > 0 {
            let Some(cipher) = self.read_cipher.as_ref() else {
                // No keys for this epoch yet. Wait for the handshake retry.
                return Vec::new();
            };
            match cipher.open(content_type, epoch, sequence, body, &version) {
                Ok(value) => {
                    plain = value;
                    plain.as_slice()
                }
                Err(_) => return Vec::new(),
            }
        } else {
            body
        };

        self.version = version;
        match content_type {
            CONTENT_ALERT => {
                self.state = State::Failed;
                self.error = Some(format!("AP 发来告警 {}", fragment.get(1).copied().unwrap_or(0)));
                Vec::new()
            }
            CONTENT_HANDSHAKE => self.handshake_messages(epoch, fragment),
            CONTENT_CHANGE_CIPHER_SPEC => {
                if fragment != [1] {
                    self.fail("ChangeCipherSpec 载荷非法");
                }
                Vec::new()
            }
            CONTENT_APPLICATION => {
                if self.state != State::Established {
                    return Vec::new();
                }
                self.application_data.push(fragment.to_vec());
                Vec::new()
            }
            other => {
                self.fail(&format!("不支持的 DTLS 内容类型 {other}"));
                Vec::new()
            }
        }
    }

    fn handshake_messages(&mut self, epoch: u16, fragment: &[u8]) -> Vec<Vec<u8>> {
        let mut responses = Vec::new();
        let mut at = 0;
        while at + HANDSHAKE_HEADER <= fragment.len() {
            let message = match decode_handshake(&fragment[at..]) {
                Ok(message) => message,
                Err(reason) => {
                    self.fail(&reason);
                    return responses;
                }
            };
            let size = HANDSHAKE_HEADER + message.body.len();
            responses.extend(self.handshake_message(epoch, &message));
            if self.state == State::Failed {
                break;
            }
            at += size;
        }
        responses
    }

    fn handshake_message(&mut self, epoch: u16, message: &Handshake) -> Vec<Vec<u8>> {
        if message.kind == HANDSHAKE_CLIENT_HELLO {
            if self.state != State::AwaitClientHello {
                return self.last_flight.clone();
            }
            self.seen.insert((message.kind, message.message_seq));
            return self.client_hello(message);
        }
        if !self.seen.insert((message.kind, message.message_seq)) {
            // A retransmitted handshake message must not enter the transcript twice.
            return Vec::new();
        }
        match message.kind {
            HANDSHAKE_FINISHED => self.client_finished(message),
            HANDSHAKE_CLIENT_KEY_EXCHANGE if epoch == 0 => self.client_key_exchange(message),
            other => {
                self.fail(&format!("意外的握手消息 {other}"));
                Vec::new()
            }
        }
    }

    fn client_hello(&mut self, message: &Handshake) -> Vec<Vec<u8>> {
        let hello = match parse_client_hello(&message.body) {
            Ok(hello) => hello,
            Err(reason) => {
                self.fail(&reason);
                return Vec::new();
            }
        };
        if hello.version != VERSION_10 && hello.version != VERSION_12 {
            self.fail("AP 只提供了不支持的 DTLS 版本");
            return Vec::new();
        }
        if hello.cookie.is_empty() {
            if self.cookie.is_empty() {
                self.cookie = random_bytes(16);
            }
            let mut body = Vec::with_capacity(3 + self.cookie.len());
            body.extend_from_slice(&self.version);
            body.push(self.cookie.len() as u8);
            body.extend_from_slice(&self.cookie);
            let verify = encode_handshake(HANDSHAKE_HELLO_VERIFY_REQUEST, 0, &body);
            self.last_flight = self.flight(&[verify]);
            return self.last_flight.clone();
        }
        if hello.cookie != self.cookie {
            self.fail("ClientHello 的 cookie 不匹配");
            return Vec::new();
        }
        if !hello.cipher_suites.contains(&CIPHER_RSA_AES_256_CBC_SHA) {
            self.fail("AP 没有提供 TLS_RSA_WITH_AES_256_CBC_SHA");
            return Vec::new();
        }
        // The cookie exchange is over: the transcript starts here, so the
        // HelloVerifyRequest that answered the first ClientHello must not stay
        // in it (RFC 6347 4.2.1). Without this reset the Finished check fails.
        self.transcript.clear();
        self.seen.clear();
        self.version = hello.version;
        self.client_random = hello.random.clone();
        // The HelloVerifyRequest took message sequence 0.
        self.server_seq = 1;
        self.session_id = {
            let mut id = vec![32u8];
            id.extend(random_bytes(32));
            id
        };
        // The first ClientHello is not part of the transcript (RFC 6347 4.2.1);
        // this one is, and goes in before the ServerHello.
        let raw = encode_handshake(message.kind, message.message_seq, &message.body);
        self.transcript.extend_from_slice(&raw);

        let mut server_hello = Vec::new();
        server_hello.extend_from_slice(&self.version);
        server_hello.extend_from_slice(&self.server_random);
        server_hello.extend_from_slice(&self.session_id);
        server_hello.extend_from_slice(&CIPHER_RSA_AES_256_CBC_SHA.to_be_bytes());
        server_hello.push(0);

        let mut certificate_body = Vec::new();
        certificate_body
            .extend_from_slice(&(self.identity.certificate.len() as u32).to_be_bytes()[1..]);
        certificate_body.extend_from_slice(&self.identity.certificate);
        let mut certificate = Vec::new();
        certificate.extend_from_slice(&(certificate_body.len() as u32).to_be_bytes()[1..]);
        certificate.extend_from_slice(&certificate_body);

        let mut flight = Vec::new();
        for (offset, (kind, body)) in [
            (HANDSHAKE_SERVER_HELLO, server_hello),
            (HANDSHAKE_CERTIFICATE, certificate),
            (HANDSHAKE_SERVER_HELLO_DONE, Vec::new()),
        ]
        .into_iter()
        .enumerate()
        {
            flight.push(encode_handshake(
                kind,
                self.server_seq.wrapping_add(offset as u16),
                &body,
            ));
        }
        self.handshakes += 1;
        self.last_flight = self.flight(&flight);
        self.state = State::AwaitClientFinished;
        self.last_flight.clone()
    }

    fn client_key_exchange(&mut self, message: &Handshake) -> Vec<Vec<u8>> {
        if message.body.len() < 2 {
            self.fail("ClientKeyExchange 太短");
            return Vec::new();
        }
        let length = u16::from_be_bytes([message.body[0], message.body[1]]) as usize;
        let Some(encrypted) = message.body.get(2..2 + length) else {
            self.fail("ClientKeyExchange 被截断");
            return Vec::new();
        };
        let pre_master = match self.identity.decrypt_pre_master(encrypted) {
            Ok(value) => value,
            Err(reason) => {
                self.fail(&reason);
                return Vec::new();
            }
        };
        if pre_master.len() != 48 {
            self.fail("预主密钥不是 48 字节");
            return Vec::new();
        }
        let raw = encode_handshake(message.kind, message.message_seq, &message.body);
        self.transcript.extend_from_slice(&raw);
        let mut seed = self.client_random.clone();
        seed.extend_from_slice(&self.server_random);
        self.master_secret = Some(crypto::prf10(&pre_master, b"master secret", &seed, 48));
        self.derive_keys();
        Vec::new()
    }

    fn derive_keys(&mut self) {
        let Some(master) = self.master_secret.clone() else {
            return;
        };
        let mut seed = self.server_random.clone();
        seed.extend_from_slice(&self.client_random);
        let block = crypto::prf10(&master, b"key expansion", &seed, 2 * MAC_SIZE + 2 * KEY_BYTES);
        let client_mac = block[..MAC_SIZE].to_vec();
        let server_mac = block[MAC_SIZE..2 * MAC_SIZE].to_vec();
        let client_key = block[2 * MAC_SIZE..2 * MAC_SIZE + KEY_BYTES].to_vec();
        let server_key = block[2 * MAC_SIZE + KEY_BYTES..].to_vec();
        self.read_cipher = Some(CipherState { key: client_key, mac_key: client_mac });
        self.write_cipher = Some(CipherState { key: server_key, mac_key: server_mac });
    }

    fn digests(&self) -> Vec<u8> {
        if self.version == VERSION_12 {
            return crypto::digest(MessageDigest::sha256(), &self.transcript);
        }
        let mut out = crypto::digest(MessageDigest::md5(), &self.transcript);
        out.extend(crypto::digest(MessageDigest::sha1(), &self.transcript));
        out
    }

    fn verify_data(&self, label: &[u8]) -> Vec<u8> {
        let master = self.master_secret.clone().unwrap_or_default();
        if self.version == VERSION_12 {
            return crypto::prf12(&master, label, &self.digests(), 12);
        }
        crypto::prf10(&master, label, &self.digests(), 12)
    }

    fn client_finished(&mut self, message: &Handshake) -> Vec<Vec<u8>> {
        if self.master_secret.is_none() {
            self.fail("Finished 先于 ClientKeyExchange 到达");
            return Vec::new();
        }
        let expected = self.verify_data(b"client finished");
        if message.body != expected {
            self.fail("客户端 Finished 校验失败");
            return Vec::new();
        }
        let raw = encode_handshake(message.kind, message.message_seq, &message.body);
        self.transcript.extend_from_slice(&raw);
        let mut records = vec![self.record(CONTENT_CHANGE_CIPHER_SPEC, &[1])];
        let verify = self.verify_data(b"server finished");
        let finished =
            encode_handshake(HANDSHAKE_FINISHED, self.server_seq.wrapping_add(3), &verify);
        self.transcript.extend_from_slice(&finished);
        records.push(self.record(CONTENT_HANDSHAKE, &finished));
        self.state = State::Established;
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_with(cookie: &[u8]) -> Vec<u8> {
        let mut hello = Vec::new();
        hello.extend_from_slice(&VERSION_10);
        hello.extend_from_slice(&[7u8; 32]);
        hello.push(0); // session id
        hello.push(cookie.len() as u8);
        hello.extend_from_slice(cookie);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&CIPHER_RSA_AES_256_CBC_SHA.to_be_bytes());
        hello.push(1);
        hello.push(0);
        hello
    }

    #[test]
    fn a_client_hello_without_a_cookie_asks_for_one() {
        let parsed = parse_client_hello(&hello_with(&[])).expect("a ClientHello");
        assert!(parsed.cookie.is_empty());
        assert_eq!(parsed.cipher_suites, vec![CIPHER_RSA_AES_256_CBC_SHA]);
        assert_eq!(parsed.random.len(), 32);
    }

    #[test]
    fn a_handshake_message_round_trips() {
        let raw = encode_handshake(HANDSHAKE_FINISHED, 3, &[9u8; 12]);
        let parsed = decode_handshake(&raw).unwrap();
        assert_eq!(parsed.kind, HANDSHAKE_FINISHED);
        assert_eq!(parsed.message_seq, 3);
        assert_eq!(parsed.body, vec![9u8; 12]);
    }

    #[test]
    fn the_plaintext_record_carries_its_sequence() {
        let record = encode_record(CONTENT_ALERT, 0, 1, &[2, 40], &VERSION_10);
        assert_eq!(&record[..3], &[21, 0xfe, 0xff]);
        assert_eq!(&record[5..11], &[0, 0, 0, 0, 0, 1]);
        assert_eq!(&record[11..13], &[0, 2]);
        assert_eq!(&record[13..], &[2, 40]);
    }
}
