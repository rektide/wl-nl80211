// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    parse_u32, parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::bytes::write_u32;

use super::{exact, parse_nlas};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211NanFunctionType {
    Publish,
    Subscribe,
    FollowUp,
    Other(u8),
}

impl From<u8> for Nl80211NanFunctionType {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Publish,
            1 => Self::Subscribe,
            2 => Self::FollowUp,
            v => Self::Other(v),
        }
    }
}
impl From<Nl80211NanFunctionType> for u8 {
    fn from(value: Nl80211NanFunctionType) -> Self {
        match value {
            Nl80211NanFunctionType::Publish => 0,
            Nl80211NanFunctionType::Subscribe => 1,
            Nl80211NanFunctionType::FollowUp => 2,
            Nl80211NanFunctionType::Other(v) => v,
        }
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct Nl80211NanPublishType: u8 {
        const SOLICITED = 1 << 0;
        const UNSOLICITED = 1 << 1;
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211NanFunctionTerminationReason {
    UserRequest,
    TtlExpired,
    Error,
    Other(u8),
}
impl From<u8> for Nl80211NanFunctionTerminationReason {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::UserRequest,
            1 => Self::TtlExpired,
            2 => Self::Error,
            v => Self::Other(v),
        }
    }
}
impl From<Nl80211NanFunctionTerminationReason> for u8 {
    fn from(value: Nl80211NanFunctionTerminationReason) -> Self {
        match value {
            Nl80211NanFunctionTerminationReason::UserRequest => 0,
            Nl80211NanFunctionTerminationReason::TtlExpired => 1,
            Nl80211NanFunctionTerminationReason::Error => 2,
            Nl80211NanFunctionTerminationReason::Other(v) => v,
        }
    }
}

/// An indexed binary value used by NAN match-filter lists.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanIndexedBytes {
    pub index: u16,
    pub value: Vec<u8>,
}
impl Nl80211NanIndexedBytes {
    pub fn new(index: u16, value: Vec<u8>) -> Self {
        Self { index, value }
    }
}
impl Nla for Nl80211NanIndexedBytes {
    fn value_len(&self) -> usize {
        self.value.len()
    }
    fn kind(&self) -> u16 {
        self.index
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.value)
    }
}
impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanIndexedBytes
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind(),
            value: buf.value().to_vec(),
        })
    }
}

const FUNC_TYPE: u16 = 1;
const SERVICE_ID: u16 = 2;
const PUBLISH_TYPE: u16 = 3;
const PUBLISH_BCAST: u16 = 4;
const SUBSCRIBE_ACTIVE: u16 = 5;
const FOLLOW_UP_ID: u16 = 6;
const FOLLOW_UP_REQ_ID: u16 = 7;
const FOLLOW_UP_DEST: u16 = 8;
const CLOSE_RANGE: u16 = 9;
const TTL: u16 = 10;
const SERVICE_INFO: u16 = 11;
const SRF: u16 = 12;
const RX_MATCH_FILTER: u16 = 13;
const TX_MATCH_FILTER: u16 = 14;
const INSTANCE_ID: u16 = 15;
const TERM_REASON: u16 = 16;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanFunctionAttr {
    FunctionType(Nl80211NanFunctionType),
    ServiceId([u8; 6]),
    PublishType(Nl80211NanPublishType),
    PublishBroadcast,
    SubscribeActive,
    FollowUpId(u8),
    FollowUpRequestorId(u8),
    FollowUpDestination([u8; 6]),
    CloseRange,
    Ttl(u32),
    ServiceInfo(Vec<u8>),
    ServiceResponseFilter(Vec<Nl80211NanSrfAttr>),
    RxMatchFilter(Vec<Nl80211NanIndexedBytes>),
    TxMatchFilter(Vec<Nl80211NanIndexedBytes>),
    InstanceId(u8),
    TerminationReason(Nl80211NanFunctionTerminationReason),
    Other(DefaultNla),
}

impl Nla for Nl80211NanFunctionAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::FunctionType(_)
            | Self::PublishType(_)
            | Self::FollowUpId(_)
            | Self::FollowUpRequestorId(_)
            | Self::InstanceId(_)
            | Self::TerminationReason(_) => 1,
            Self::ServiceId(_) | Self::FollowUpDestination(_) => 6,
            Self::PublishBroadcast
            | Self::SubscribeActive
            | Self::CloseRange => 0,
            Self::Ttl(_) => 4,
            Self::ServiceInfo(v) => v.len(),
            Self::ServiceResponseFilter(v) => v.as_slice().buffer_len(),
            Self::RxMatchFilter(v) | Self::TxMatchFilter(v) => {
                v.as_slice().buffer_len()
            }
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::FunctionType(_) => FUNC_TYPE,
            Self::ServiceId(_) => SERVICE_ID,
            Self::PublishType(_) => PUBLISH_TYPE,
            Self::PublishBroadcast => PUBLISH_BCAST,
            Self::SubscribeActive => SUBSCRIBE_ACTIVE,
            Self::FollowUpId(_) => FOLLOW_UP_ID,
            Self::FollowUpRequestorId(_) => FOLLOW_UP_REQ_ID,
            Self::FollowUpDestination(_) => FOLLOW_UP_DEST,
            Self::CloseRange => CLOSE_RANGE,
            Self::Ttl(_) => TTL,
            Self::ServiceInfo(_) => SERVICE_INFO,
            Self::ServiceResponseFilter(_) => SRF | NLA_F_NESTED,
            Self::RxMatchFilter(_) => RX_MATCH_FILTER | NLA_F_NESTED,
            Self::TxMatchFilter(_) => TX_MATCH_FILTER | NLA_F_NESTED,
            Self::InstanceId(_) => INSTANCE_ID,
            Self::TerminationReason(_) => TERM_REASON,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::FunctionType(v) => buffer[0] = (*v).into(),
            Self::ServiceId(v) | Self::FollowUpDestination(v) => {
                buffer.copy_from_slice(v)
            }
            Self::PublishType(v) => buffer[0] = v.bits(),
            Self::PublishBroadcast
            | Self::SubscribeActive
            | Self::CloseRange => {}
            Self::FollowUpId(v)
            | Self::FollowUpRequestorId(v)
            | Self::InstanceId(v) => buffer[0] = *v,
            Self::Ttl(v) => write_u32(buffer, *v),
            Self::ServiceInfo(v) => buffer.copy_from_slice(v),
            Self::ServiceResponseFilter(v) => v.as_slice().emit(buffer),
            Self::RxMatchFilter(v) | Self::TxMatchFilter(v) => {
                v.as_slice().emit(buffer)
            }
            Self::TerminationReason(v) => buffer[0] = (*v).into(),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanFunctionAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind() {
            FUNC_TYPE => Self::FunctionType(
                parse_u8(p).context("invalid NAN function type")?.into(),
            ),
            SERVICE_ID => Self::ServiceId(exact(p, "NAN service ID")?),
            PUBLISH_TYPE => {
                Self::PublishType(Nl80211NanPublishType::from_bits_retain(
                    parse_u8(p).context("invalid NAN publish type")?,
                ))
            }
            PUBLISH_BCAST => Self::PublishBroadcast,
            SUBSCRIBE_ACTIVE => Self::SubscribeActive,
            FOLLOW_UP_ID => Self::FollowUpId(
                parse_u8(p).context("invalid NAN follow-up ID")?,
            ),
            FOLLOW_UP_REQ_ID => Self::FollowUpRequestorId(
                parse_u8(p).context("invalid NAN follow-up requestor ID")?,
            ),
            FOLLOW_UP_DEST => Self::FollowUpDestination(exact(
                p,
                "NAN follow-up destination",
            )?),
            CLOSE_RANGE => Self::CloseRange,
            TTL => Self::Ttl(parse_u32(p).context("invalid NAN function TTL")?),
            SERVICE_INFO => Self::ServiceInfo(p.to_vec()),
            SRF => Self::ServiceResponseFilter(parse_nlas(
                p,
                "invalid NAN service response filter",
            )?),
            RX_MATCH_FILTER | TX_MATCH_FILTER => {
                let mut values = Vec::new();
                for nla in NlasIterator::new(p) {
                    values.push(Nl80211NanIndexedBytes::parse(
                        &nla.context("invalid NAN match filter")?,
                    )?);
                }
                if buf.kind() == RX_MATCH_FILTER {
                    Self::RxMatchFilter(values)
                } else {
                    Self::TxMatchFilter(values)
                }
            }
            INSTANCE_ID => Self::InstanceId(
                parse_u8(p).context("invalid NAN instance ID")?,
            ),
            TERM_REASON => Self::TerminationReason(
                parse_u8(p)
                    .context("invalid NAN termination reason")?
                    .into(),
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN function attribute")?,
            ),
        })
    }
}

const SRF_INCLUDE: u16 = 1;
const SRF_BF: u16 = 2;
const SRF_BF_IDX: u16 = 3;
const SRF_MAC_ADDRS: u16 = 4;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanSrfAttr {
    Include,
    BloomFilter(Vec<u8>),
    BloomFilterIndex(u8),
    MacAddresses(Vec<Nl80211NanIndexedMac>),
    Other(DefaultNla),
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanIndexedMac {
    pub index: u16,
    pub address: [u8; 6],
}
impl Nla for Nl80211NanIndexedMac {
    fn value_len(&self) -> usize {
        6
    }
    fn kind(&self) -> u16 {
        self.index
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.address)
    }
}
impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanIndexedMac
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind(),
            address: exact(buf.value(), "NAN SRF MAC address")?,
        })
    }
}

impl Nla for Nl80211NanSrfAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::Include => 0,
            Self::BloomFilter(v) => v.len(),
            Self::BloomFilterIndex(_) => 1,
            Self::MacAddresses(v) => v.as_slice().buffer_len(),
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::Include => SRF_INCLUDE,
            Self::BloomFilter(_) => SRF_BF,
            Self::BloomFilterIndex(_) => SRF_BF_IDX,
            Self::MacAddresses(_) => SRF_MAC_ADDRS | NLA_F_NESTED,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Include => {}
            Self::BloomFilter(v) => buffer.copy_from_slice(v),
            Self::BloomFilterIndex(v) => buffer[0] = *v,
            Self::MacAddresses(v) => v.as_slice().emit(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}
impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanSrfAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(match buf.kind() {
            SRF_INCLUDE => Self::Include,
            SRF_BF => Self::BloomFilter(buf.value().to_vec()),
            SRF_BF_IDX => Self::BloomFilterIndex(
                parse_u8(buf.value())
                    .context("invalid NAN SRF bloom filter index")?,
            ),
            SRF_MAC_ADDRS => Self::MacAddresses(parse_nlas(
                buf.value(),
                "invalid NAN SRF MAC list",
            )?),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN SRF attribute")?,
            ),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanMatchAttr {
    LocalFunction(Vec<Nl80211NanFunctionAttr>),
    PeerFunction(Vec<Nl80211NanFunctionAttr>),
    Other(DefaultNla),
}
impl Nla for Nl80211NanMatchAttr {
    fn value_len(&self) -> usize {
        match self {
            Self::LocalFunction(v) | Self::PeerFunction(v) => {
                v.as_slice().buffer_len()
            }
            Self::Other(v) => v.value_len(),
        }
    }
    fn kind(&self) -> u16 {
        match self {
            Self::LocalFunction(_) => 1,
            Self::PeerFunction(_) => 2,
            Self::Other(v) => v.kind(),
        }
    }
    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::LocalFunction(v) | Self::PeerFunction(v) => {
                v.as_slice().emit(buffer)
            }
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

/// A checked service response filter for request construction.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanServiceResponseFilter {
    attributes: Vec<Nl80211NanSrfAttr>,
}

impl Nl80211NanServiceResponseFilter {
    pub fn bloom(
        include: bool,
        filter: Vec<u8>,
        index: u8,
    ) -> Result<Self, &'static str> {
        if filter.is_empty() || filter.len() > 255 {
            return Err("a NAN bloom filter must contain 1..=255 bytes");
        }
        let mut attributes = Vec::with_capacity(3);
        if include {
            attributes.push(Nl80211NanSrfAttr::Include);
        }
        attributes.push(Nl80211NanSrfAttr::BloomFilter(filter));
        attributes.push(Nl80211NanSrfAttr::BloomFilterIndex(index));
        Ok(Self { attributes })
    }

    pub fn mac_addresses(
        include: bool,
        addresses: Vec<[u8; 6]>,
    ) -> Result<Self, &'static str> {
        if addresses.is_empty() || addresses.len() > 255 {
            return Err("a NAN SRF MAC list must contain 1..=255 addresses");
        }
        let mut attributes = Vec::with_capacity(2);
        if include {
            attributes.push(Nl80211NanSrfAttr::Include);
        }
        attributes.push(Nl80211NanSrfAttr::MacAddresses(
            addresses
                .into_iter()
                .enumerate()
                .map(|(index, address)| Nl80211NanIndexedMac {
                    index: index as u16,
                    address,
                })
                .collect(),
        ));
        Ok(Self { attributes })
    }

    pub fn into_attributes(self) -> Vec<Nl80211NanSrfAttr> {
        self.attributes
    }
}
impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanMatchAttr
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Ok(match buf.kind() {
            1 => Self::LocalFunction(parse_nlas(
                buf.value(),
                "invalid local NAN match function",
            )?),
            2 => Self::PeerFunction(parse_nlas(
                buf.value(),
                "invalid peer NAN match function",
            )?),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN match attribute")?,
            ),
        })
    }
}
