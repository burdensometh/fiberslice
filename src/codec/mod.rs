use std::error::Error;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

pub const TPID_8021Q: u16 = 0x8100;
pub const TPID_8021AD: u16 = 0x88a8;
pub const MIN_FRAME_WITHOUT_FCS: usize = 60;
pub const MAX_FRAME_WITHOUT_FCS: usize = 1518;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    pub const BROADCAST: Self = Self([0xff; 6]);
    pub const ZERO: Self = Self([0; 6]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    pub fn is_multicast(self) -> bool {
        self.0[0] & 1 == 1
    }

    pub fn is_unicast(self) -> bool {
        !self.is_multicast() && self != Self::ZERO
    }

    pub fn is_locally_administered(self) -> bool {
        self.0[0] & 2 == 2
    }
}

impl Display for MacAddr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = CodecError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() != 6 {
            return Err(CodecError::InvalidMac(value.to_owned()));
        }
        let mut bytes = [0u8; 6];
        for (index, part) in parts.into_iter().enumerate() {
            if part.len() != 2 {
                return Err(CodecError::InvalidMac(value.to_owned()));
            }
            bytes[index] = u8::from_str_radix(part, 16)
                .map_err(|_| CodecError::InvalidMac(value.to_owned()))?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VlanId(u16);

impl VlanId {
    pub const MIN: u16 = 1;
    pub const MAX: u16 = 4094;

    pub fn new(value: u16) -> Result<Self, CodecError> {
        if (Self::MIN..=Self::MAX).contains(&value) {
            Ok(Self(value))
        } else {
            Err(CodecError::ReservedVlan(value))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl Display for VlanId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for VlanId {
    type Err = CodecError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value
            .parse::<u16>()
            .map_err(|_| CodecError::ReservedVlan(4095))?;
        Self::new(number)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlanTag {
    pub pcp: u8,
    pub dei: bool,
    /// VID zero is a priority tag and is mapped by the receiving port.
    pub vid: u16,
}

impl VlanTag {
    pub fn new(pcp: u8, dei: bool, vid: u16) -> Result<Self, CodecError> {
        if pcp > 7 {
            return Err(CodecError::InvalidPriority(pcp));
        }
        if vid > VlanId::MAX {
            return Err(CodecError::ReservedVlan(vid));
        }
        Ok(Self { pcp, dei, vid })
    }

    pub fn tci(self) -> u16 {
        ((self.pcp as u16) << 13) | ((self.dei as u16) << 12) | self.vid
    }

    pub fn from_tci(tci: u16) -> Result<Self, CodecError> {
        let vid = tci & 0x0fff;
        if vid == 4095 {
            return Err(CodecError::ReservedVlan(vid));
        }
        Ok(Self {
            pcp: ((tci >> 13) & 0x7) as u8,
            dei: (tci & 0x1000) != 0,
            vid,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EthernetFrame {
    pub destination: MacAddr,
    pub source: MacAddr,
    pub tag: Option<VlanTag>,
    pub ether_type: u16,
    pub payload: Vec<u8>,
}

impl EthernetFrame {
    pub fn new(
        destination: MacAddr,
        source: MacAddr,
        tag: Option<VlanTag>,
        ether_type: u16,
        payload: Vec<u8>,
    ) -> Result<Self, CodecError> {
        let frame = Self {
            destination,
            source,
            tag,
            ether_type,
            payload,
        };
        if frame.encoded_len() > MAX_FRAME_WITHOUT_FCS {
            return Err(CodecError::FrameTooLong(frame.encoded_len()));
        }
        Ok(frame)
    }

    pub fn encoded_len(&self) -> usize {
        14 + usize::from(self.tag.is_some()) * 4 + self.payload.len()
    }

    pub fn wire_len(&self, pad_to_minimum: bool) -> usize {
        if pad_to_minimum {
            self.encoded_len().max(MIN_FRAME_WITHOUT_FCS)
        } else {
            self.encoded_len()
        }
    }

    pub fn encode(&self, pad_to_minimum: bool) -> Result<Vec<u8>, CodecError> {
        let final_len = self.wire_len(pad_to_minimum);
        if final_len > MAX_FRAME_WITHOUT_FCS {
            return Err(CodecError::FrameTooLong(final_len));
        }
        let mut bytes = Vec::with_capacity(final_len);
        bytes.extend_from_slice(&self.destination.octets());
        bytes.extend_from_slice(&self.source.octets());
        if let Some(tag) = self.tag {
            bytes.extend_from_slice(&TPID_8021Q.to_be_bytes());
            bytes.extend_from_slice(&tag.tci().to_be_bytes());
        }
        bytes.extend_from_slice(&self.ether_type.to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes.resize(final_len, 0);
        Ok(bytes)
    }

    pub fn with_tag(&self, tag: Option<VlanTag>) -> Self {
        let mut copy = self.clone();
        copy.tag = tag;
        copy
    }
}

pub fn decode(bytes: &[u8]) -> Result<EthernetFrame, CodecError> {
    if bytes.len() < 14 {
        return Err(CodecError::FrameTooShort(bytes.len()));
    }
    if bytes.len() > MAX_FRAME_WITHOUT_FCS {
        return Err(CodecError::FrameTooLong(bytes.len()));
    }
    let destination = MacAddr::new(bytes[0..6].try_into().expect("fixed destination"));
    let source = MacAddr::new(bytes[6..12].try_into().expect("fixed source"));
    let outer = u16::from_be_bytes([bytes[12], bytes[13]]);
    let (tag, ether_type, payload_offset) = if outer == TPID_8021Q {
        if bytes.len() < 18 {
            return Err(CodecError::FrameTooShort(bytes.len()));
        }
        let tag = VlanTag::from_tci(u16::from_be_bytes([bytes[14], bytes[15]]))?;
        let inner = u16::from_be_bytes([bytes[16], bytes[17]]);
        if inner == TPID_8021Q || inner == TPID_8021AD {
            return Err(CodecError::StackedTag(inner));
        }
        (Some(tag), inner, 18)
    } else if outer == TPID_8021AD {
        return Err(CodecError::StackedTag(outer));
    } else {
        (None, outer, 14)
    };
    Ok(EthernetFrame {
        destination,
        source,
        tag,
        ether_type,
        payload: bytes[payload_offset..].to_vec(),
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn hex_decode(value: &str) -> Result<Vec<u8>, CodecError> {
    if value.len() % 2 != 0 {
        return Err(CodecError::InvalidHex(value.to_owned()));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        let byte = u8::from_str_radix(&value[index..index + 2], 16)
            .map_err(|_| CodecError::InvalidHex(value.to_owned()))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CodecError {
    FrameTooShort(usize),
    FrameTooLong(usize),
    ReservedVlan(u16),
    InvalidPriority(u8),
    InvalidMac(String),
    InvalidHex(String),
    StackedTag(u16),
}

impl Display for CodecError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FrameTooShort(size) => write!(f, "ethernet frame is too short: {size}"),
            Self::FrameTooLong(size) => write!(f, "ethernet frame is too long: {size}"),
            Self::ReservedVlan(vlan) => write!(f, "VLAN {vlan} is reserved or out of range"),
            Self::InvalidPriority(pcp) => write!(f, "PCP {pcp} is outside 0..=7"),
            Self::InvalidMac(mac) => write!(f, "invalid MAC address {mac}"),
            Self::InvalidHex(value) => write!(f, "invalid hexadecimal bytes {value}"),
            Self::StackedTag(tpid) => {
                write!(f, "stacked VLAN tag TPID 0x{tpid:04x} is unsupported")
            }
        }
    }
}

impl Error for CodecError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(value: &str) -> MacAddr {
        value.parse().unwrap()
    }

    #[test]
    fn tagged_round_trip_is_byte_exact_without_padding() {
        let frame = EthernetFrame::new(
            mac("02:00:00:00:00:02"),
            mac("02:00:00:00:00:01"),
            Some(VlanTag::new(5, true, 20).unwrap()),
            0x0800,
            vec![1, 2, 3, 4, 5],
        )
        .unwrap();
        let bytes = frame.encode(false).unwrap();
        assert_eq!(decode(&bytes).unwrap(), frame);
        assert_eq!(u16::from_be_bytes([bytes[12], bytes[13]]), TPID_8021Q);
    }

    #[test]
    fn minimum_padding_is_preserved_as_payload_by_decoder() {
        let frame = EthernetFrame::new(
            MacAddr::BROADCAST,
            mac("02:00:00:00:00:01"),
            None,
            0x88b5,
            vec![7, 8],
        )
        .unwrap();
        let bytes = frame.encode(true).unwrap();
        assert_eq!(bytes.len(), MIN_FRAME_WITHOUT_FCS);
        assert_eq!(decode(&bytes).unwrap().encode(false).unwrap(), bytes);
    }

    #[test]
    fn stacked_tag_and_reserved_vid_are_rejected() {
        let mut bytes = vec![0xff; 12];
        bytes.extend_from_slice(&TPID_8021Q.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&TPID_8021Q.to_be_bytes());
        assert!(matches!(decode(&bytes), Err(CodecError::StackedTag(_))));
        assert!(VlanTag::new(0, false, 4095).is_err());
    }
}
