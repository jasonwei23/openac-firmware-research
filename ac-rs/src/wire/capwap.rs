//! CAPWAP framing (RFC 5415 4.1-4.3): the 8-byte header, the 8-byte control
//! header, and message elements.
//!
//! Two vendor details decide whether an AP accepts a message, and both are
//! reproduced here rather than taken from the RFC:
//!
//! * the control header declares the element length as `bytes + 3`;
//! * every captured vendor message carries `rid = 1, wbid = 1, t = 1`.

pub const CONTROL_PORT: u16 = 5246;

pub const VERSION: u8 = 0;
pub const TYPE_CLEAR: u8 = 0;
pub const TYPE_DTLS: u8 = 1;

pub const DTLS_HEADER: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
const HEADER_LEN: usize = 8;
const CONTROL_LEN: usize = 8;
/// The vendor's length convention: element bytes plus three.
pub const VENDOR_LENGTH_SKEW: u16 = 3;

pub const MSG_DISCOVERY_REQUEST: u32 = 1;
pub const MSG_DISCOVERY_RESPONSE: u32 = 2;
pub const MSG_JOIN_REQUEST: u32 = 3;
pub const MSG_JOIN_RESPONSE: u32 = 4;
pub const MSG_CONFIG_STATUS_REQUEST: u32 = 5;
pub const MSG_CONFIG_STATUS_RESPONSE: u32 = 6;
pub const MSG_CONFIG_UPDATE_REQUEST: u32 = 7;
pub const MSG_CONFIG_UPDATE_RESPONSE: u32 = 8;
pub const MSG_WTP_EVENT_REQUEST: u32 = 9;
pub const MSG_WTP_EVENT_RESPONSE: u32 = 10;
pub const MSG_CHANGE_STATE_REQUEST: u32 = 11;
pub const MSG_CHANGE_STATE_RESPONSE: u32 = 12;
pub const MSG_ECHO_REQUEST: u32 = 13;
pub const MSG_ECHO_RESPONSE: u32 = 14;
pub const MSG_IMAGE_DATA_REQUEST: u32 = 15;
pub const MSG_IMAGE_DATA_RESPONSE: u32 = 16;
pub const MSG_RESET_REQUEST: u32 = 17;
pub const MSG_RESET_RESPONSE: u32 = 18;

pub fn message_name(msg_type: u32) -> &'static str {
    match msg_type {
        MSG_DISCOVERY_REQUEST => "Discovery Request",
        MSG_DISCOVERY_RESPONSE => "Discovery Response",
        MSG_JOIN_REQUEST => "Join Request",
        MSG_JOIN_RESPONSE => "Join Response",
        MSG_CONFIG_STATUS_REQUEST => "Configuration Status Request",
        MSG_CONFIG_STATUS_RESPONSE => "Configuration Status Response",
        MSG_CONFIG_UPDATE_REQUEST => "Configuration Update Request",
        MSG_CONFIG_UPDATE_RESPONSE => "Configuration Update Response",
        MSG_WTP_EVENT_REQUEST => "WTP Event Request",
        MSG_WTP_EVENT_RESPONSE => "WTP Event Response",
        MSG_CHANGE_STATE_REQUEST => "Change State Event Request",
        MSG_CHANGE_STATE_RESPONSE => "Change State Event Response",
        MSG_ECHO_REQUEST => "Echo Request",
        MSG_ECHO_RESPONSE => "Echo Response",
        MSG_IMAGE_DATA_REQUEST => "Image Data Request",
        MSG_IMAGE_DATA_RESPONSE => "Image Data Response",
        MSG_RESET_REQUEST => "Reset Request",
        MSG_RESET_RESPONSE => "Reset Response",
        // The vendor's own service message: an add is 0x0033DD01 and its
        // acknowledgement the next type up.
        0x0033_DD01 => "WLAN Add (vendor)",
        0x0033_DD02 => "WLAN Add Response (vendor)",
        _ => "unknown",
    }
}

pub const EL_AC_DESCRIPTOR: u16 = 1;
pub const EL_AC_NAME: u16 = 4;
pub const EL_CAPWAP_CONTROL_IPV4: u16 = 10;
pub const EL_LOCAL_IPV4: u16 = 30;
pub const EL_RESULT_CODE: u16 = 33;
pub const EL_VENDOR_PAYLOAD: u16 = 37;
pub const EL_LOCAL_IPV6: u16 = 54;

/// AC Descriptor DTLS policy bit (RFC 5415 4.6.1): the clear-text data channel
/// is allowed, which is what a controller with no data channel declares.
pub const DTLS_POLICY_CLEAR: u8 = 0x40;

#[derive(Clone, Copy, Debug, Default)]
pub struct HeaderFields {
    pub rid: u8,
    pub wbid: u8,
    pub t: u8,
}

/// The header every captured vendor message carries.
pub const VENDOR_HEADER: HeaderFields = HeaderFields { rid: 1, wbid: 1, t: 1 };

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Clear,
    Dtls,
}

/// Which transport a datagram arrived on; an unknown first byte is an error.
pub fn classify(datagram: &[u8]) -> Result<Payload, String> {
    let Some(first) = datagram.first() else {
        return Err("empty datagram".to_string());
    };
    if first >> 4 != VERSION {
        return Err(format!("unsupported CAPWAP version {}", first >> 4));
    }
    match first & 0x0f {
        TYPE_CLEAR => Ok(Payload::Clear),
        TYPE_DTLS => Ok(Payload::Dtls),
        other => Err(format!("unsupported CAPWAP payload type {other}")),
    }
}

pub fn unwrap_dtls(datagram: &[u8]) -> Result<&[u8], String> {
    if datagram.len() < DTLS_HEADER.len() {
        return Err("truncated CAPWAP DTLS header".to_string());
    }
    if datagram[..DTLS_HEADER.len()] != DTLS_HEADER {
        return Err("not a CAPWAP DTLS datagram".to_string());
    }
    Ok(&datagram[DTLS_HEADER.len()..])
}

pub fn wrap_dtls(record: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(record.len() + DTLS_HEADER.len());
    out.extend_from_slice(&DTLS_HEADER);
    out.extend_from_slice(record);
    out
}

pub fn encode_element(element_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.extend_from_slice(&element_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

pub fn decode_elements(block: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < block.len() {
        if block.len() - at < 4 {
            return Err("truncated message element header".to_string());
        }
        let kind = u16::from_be_bytes([block[at], block[at + 1]]);
        let length = u16::from_be_bytes([block[at + 2], block[at + 3]]) as usize;
        at += 4;
        if length > block.len() - at {
            return Err(format!("message element {kind} overruns the block"));
        }
        out.push((kind, block[at..at + length].to_vec()));
        at += length;
    }
    Ok(out)
}

/// One complete clear-text control message.
pub fn encode_control(
    msg_type: u32,
    sequence: u8,
    elements: &[u8],
    header: HeaderFields,
    vendor_length: bool,
) -> Vec<u8> {
    let declared =
        elements.len() as u16 + if vendor_length { VENDOR_LENGTH_SKEW } else { 0 };
    let mut out = Vec::with_capacity(HEADER_LEN + CONTROL_LEN + elements.len());
    out.push((VERSION << 4) | TYPE_CLEAR);
    out.push(((HEADER_LEN as u8 / 4) << 3) | (header.rid >> 2));
    out.push(((header.rid & 0x03) << 6) | (header.wbid << 1) | header.t);
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.push(sequence);
    out.extend_from_slice(&declared.to_be_bytes());
    out.push(0);
    out.extend_from_slice(elements);
    out
}

#[derive(Clone, Debug)]
pub struct Message {
    /// The full 32-bit type: the vendor WLAN messages are 0x0033dd01.
    pub msg_type: u32,
    pub sequence: u8,
    pub flags: u8,
    pub elements: Vec<(u16, Vec<u8>)>,
    pub trailing: usize,
    pub size: usize,
}

impl Message {
    pub fn element(&self, kind: u16) -> Option<&[u8]> {
        self.elements
            .iter()
            .find(|(candidate, _)| *candidate == kind)
            .map(|(_, value)| value.as_slice())
    }

    pub fn result_code(&self) -> Option<u32> {
        self.element(EL_RESULT_CODE)
            .filter(|value| value.len() >= 4)
            .map(|value| u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
    }

    pub fn name(&self) -> &'static str {
        message_name(self.msg_type)
    }
}

/// Parse one control message from a decrypted CAPWAP payload.
///
/// The AP encrypts the CAPWAP header it built, so the plaintext can still say
/// "DTLS" in the payload type; that bit is cleared before parsing.
pub fn decode_control(payload: &[u8]) -> Result<Message, String> {
    let mut block = payload.to_vec();
    if let Some(first) = block.first_mut() {
        if *first & 0x0f == TYPE_DTLS {
            *first &= 0xf0;
        }
    }
    if block.len() < HEADER_LEN + CONTROL_LEN {
        return Err("truncated control message".to_string());
    }
    let hlen = (block[1] >> 3) as usize * 4;
    if hlen < HEADER_LEN || hlen > block.len() {
        return Err(format!("CAPWAP header length {hlen} is out of range"));
    }
    let start = hlen;
    let msg_type = u32::from_be_bytes([
        block[start],
        block[start + 1],
        block[start + 2],
        block[start + 3],
    ]);
    let sequence = block[start + 4];
    let declared = u16::from_be_bytes([block[start + 5], block[start + 6]]) as usize;
    let flags = block[start + 7];
    let body = &block[start + CONTROL_LEN..];
    let scope = if declared == body.len() + VENDOR_LENGTH_SKEW as usize {
        body.len()
    } else if declared <= body.len() {
        declared
    } else {
        return Err("truncated message element block".to_string());
    };
    let trailing = body.len() - scope;
    Ok(Message {
        msg_type,
        sequence,
        flags,
        elements: decode_elements(&body[..scope])?,
        trailing,
        size: start + CONTROL_LEN + scope,
    })
}

/// Split a payload that carries several messages back to back.
pub fn split_messages(payload: &[u8]) -> Result<Vec<Message>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        let message = decode_control(&payload[at..])?;
        if message.size == 0 || message.size > payload.len() - at {
            return Err("control message length exceeds the payload".to_string());
        }
        at += message.size;
        out.push(message);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_state_response_declares_three() {
        let block = encode_control(MSG_CHANGE_STATE_RESPONSE, 7, &[], VENDOR_HEADER, true);
        assert_eq!(block.len(), HEADER_LEN + CONTROL_LEN);
        assert_eq!(&block[13..15], &[0, 3]);
        assert_eq!(&block[..4], &[0x00, 0x10, 0x43, 0x00]);
        let message = decode_control(&block).unwrap();
        assert_eq!(message.msg_type, MSG_CHANGE_STATE_RESPONSE);
        assert_eq!(message.sequence, 7);
        assert!(message.elements.is_empty());
    }

    #[test]
    fn elements_round_trip() {
        let mut elements = encode_element(EL_RESULT_CODE, &[0, 0, 0, 0]);
        elements.extend(encode_element(4, b"TL-AC100"));
        let block = encode_control(MSG_DISCOVERY_RESPONSE, 1, &elements, VENDOR_HEADER, true);
        let message = decode_control(&block).unwrap();
        assert_eq!(message.element(4), Some(b"TL-AC100".as_slice()));
        assert_eq!(message.result_code(), Some(0));
    }

    #[test]
    fn the_dtls_bit_inside_the_plaintext_is_ignored() {
        let mut block = encode_control(MSG_ECHO_REQUEST, 9, &[], VENDOR_HEADER, true);
        block[0] |= TYPE_DTLS;
        assert_eq!(decode_control(&block).unwrap().sequence, 9);
    }

    #[test]
    fn a_dtls_datagram_unwraps() {
        let wrapped = wrap_dtls(&[0x16, 0xfe, 0xff]);
        assert_eq!(unwrap_dtls(&wrapped).unwrap(), &[0x16, 0xfe, 0xff]);
        assert_eq!(classify(&wrapped).unwrap(), Payload::Dtls);
        assert_eq!(classify(&[0x00, 0x10]).unwrap(), Payload::Clear);
    }

    #[test]
    fn a_captured_header_round_trips() {
        // The vendor's own header from the capture: rid 1, wbid 1, t 1.
        let block = encode_control(MSG_JOIN_RESPONSE, 8, &[], VENDOR_HEADER, true);
        assert_eq!(&block[..4], &[0x00, 0x10, 0x43, 0x00]);
        let message = decode_control(&block).unwrap();
        assert_eq!(message.msg_type, MSG_JOIN_RESPONSE);
        assert_eq!(message.sequence, 8);
    }
}
