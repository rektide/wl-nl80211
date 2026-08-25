// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 * Copyright 2015-2017	Intel Deutschland GmbH
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */

use netlink_packet_core::{
    parse_u32, parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext,
    Nla, NlaBuffer, NlasIterator, Parseable,
};

use crate::{
    bytes::write_u32,
    mac::ETH_ALEN,
};

// enum nl80211_nan_func_attributes.
pub(crate) const NL80211_NAN_FUNC_TYPE: u16 = 0;
pub(crate) const NL80211_NAN_FUNC_SERVICE_ID: u16 = 1;
pub(crate) const NL80211_NAN_FUNC_PUBLISH_TYPE: u16 = 2;
const NL80211_NAN_FUNC_PUBLISH_BCAST: u16 = 3;
const NL80211_NAN_FUNC_SUBSCRIBE_ACTIVE: u16 = 4;
const NL80211_NAN_FUNC_FOLLOW_UP_ID: u16 = 5;
const NL80211_NAN_FUNC_FOLLOW_UP_REQ_ID: u16 = 6;
pub(crate) const NL80211_NAN_FUNC_FOLLOW_UP_DEST: u16 = 7;
const NL80211_NAN_FUNC_CLOSE_RANGE: u16 = 8;
pub(crate) const NL80211_NAN_FUNC_TTL: u16 = 9;
pub(crate) const NL80211_NAN_FUNC_SERVICE_INFO: u16 = 10;
pub(crate) const NL80211_NAN_FUNC_SRF: u16 = 11;
pub(crate) const NL80211_NAN_FUNC_RX_MATCH_FILTER: u16 = 12;
pub(crate) const NL80211_NAN_FUNC_TX_MATCH_FILTER: u16 = 13;
pub(crate) const NL80211_NAN_FUNC_INSTANCE_ID: u16 = 14;
pub(crate) const NL80211_NAN_FUNC_TERM_REASON: u16 = 15;

// enum nl80211_nan_srf_attributes.
pub(crate) const NL80211_NAN_SRF_INCLUDE: u16 = 0;
pub(crate) const NL80211_NAN_SRF_BF: u16 = 1;
pub(crate) const NL80211_NAN_SRF_BF_IDX: u16 = 2;
pub(crate) const NL80211_NAN_SRF_MAC_ADDRS: u16 = 3;

/// The length of a NAN service ID: the six-byte hash of the service name
/// as specified by the Wi-Fi Aware specification.
pub const NL80211_NAN_FUNC_SERVICE_ID_LEN: usize = 6;

/// The type of a NAN function (enum nl80211_nan_function_type).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Nl80211NanFunctionType {
    /// `NL80211_NAN_FUNC_PUBLISH`: publish a service.
    Publish,
    /// `NL80211_NAN_FUNC_SUBSCRIBE`: subscribe to a service.
    Subscribe,
    /// `NL80211_NAN_FUNC_FOLLOW_UP`: send a follow-up Service Discovery
    /// Frame to one peer.
    FollowUp,
    /// Unknown / future kernel function type.
    Other(u8),
}

impl From<u8> for Nl80211NanFunctionType {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Publish,
            1 => Self::Subscribe,
            2 => Self::FollowUp,
            other => Self::Other(other),
        }
    }
}

impl From<Nl80211NanFunctionType> for u8 {
    fn from(v: Nl80211NanFunctionType) -> Self {
        match v {
            Nl80211NanFunctionType::Publish => 0,
            Nl80211NanFunctionType::Subscribe => 1,
            Nl80211NanFunctionType::FollowUp => 2,
            Nl80211NanFunctionType::Other(v) => v,
        }
    }
}

bitflags::bitflags! {
    /// How the publish Service Discovery Frame is transmitted
    /// (enum nl80211_nan_publish_type). At least one of the two flags must
    /// be set for a publish function.
    // Kernel data type: enum nl80211_nan_publish_type
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Nl80211NanPublishType: u8 {
        /// The publish is solicited (responds to soliciting subscribers).
        const Solicited = 1 << 0;
        /// The publish is unsolicited (periodically transmitted).
        const Unsolicited = 1 << 1;
    }
}

/// Why a NAN function was terminated
/// (enum nl80211_nan_func_term_reason), reported by the kernel in the
/// `NL80211_CMD_DEL_NAN_FUNCTION` termination notification.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Nl80211NanTermReason {
    /// Termination was requested by user space.
    UserRequest,
    /// The function TTL expired.
    TtlExpired,
    /// The device errored out.
    Error,
    /// Unknown / future kernel termination reason.
    Other(u8),
}

impl From<u8> for Nl80211NanTermReason {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::UserRequest,
            1 => Self::TtlExpired,
            2 => Self::Error,
            other => Self::Other(other),
        }
    }
}

impl From<Nl80211NanTermReason> for u8 {
    fn from(v: Nl80211NanTermReason) -> Self {
        match v {
            Nl80211NanTermReason::UserRequest => 0,
            Nl80211NanTermReason::TtlExpired => 1,
            Nl80211NanTermReason::Error => 2,
            Nl80211NanTermReason::Other(v) => v,
        }
    }
}

/// One entry list of the `NL80211_NAN_FUNC_{RX,TX}_MATCH_FILTER` nested
/// attributes: opaque byte blobs matched against received/transmitted SDF
/// service information.
///
/// The kernel ignores entry kinds and consumes entries positionally; we
/// emit them with kind `(index + 1)` like wpa_supplicant does.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Nl80211NanMatchFilter(pub Vec<Vec<u8>>);

impl Nl80211NanMatchFilter {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Vec::new();
        for nla in NlasIterator::new(payload) {
            let nla =
                &nla.context("Invalid NAN function match filter")?;
            ret.push(nla.value().to_vec());
        }
        Ok(Self(ret))
    }

    fn to_nlas(&self) -> Vec<DefaultNla> {
        self.0
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                DefaultNla::new(index as u16 + 1, entry.clone())
            })
            .collect()
    }
}

impl Nla for Nl80211NanMatchFilter {
    fn value_len(&self) -> usize {
        self.to_nlas().as_slice().buffer_len()
    }

    fn kind(&self) -> u16 {
        netlink_packet_core::NLA_F_NESTED
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        self.to_nlas().as_slice().emit(buffer)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanMatchFilter
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Self::parse(buf.value())
    }
}

/// A NAN Service Response Filter (`NL80211_NAN_FUNC_SRF`): either a Bloom
/// filter or a MAC address list, never both at once on request.
///
/// [`include`](Self::include) controls whether matching peers are allowed
/// (`true`) or rejected (`false`).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanSrf {
    /// `NL80211_NAN_SRF_INCLUDE`: whether the filter includes or excludes
    /// the matching peers.
    pub include: bool,
    /// `NL80211_NAN_SRF_BF`: the Bloom filter bitmap.
    pub bloom_filter: Option<Vec<u8>>,
    /// `NL80211_NAN_SRF_BF_IDX`: the Bloom filter hash index.
    pub bloom_filter_idx: Option<u8>,
    /// `NL80211_NAN_SRF_MAC_ADDRS`: the MAC address list alternative.
    pub mac_addrs: Vec<[u8; ETH_ALEN]>,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip. Note that decoding a
    /// payload carrying both filter forms keeps both; the kernel rejects
    /// such requests.
    pub other: Vec<DefaultNla>,
}

/// Child attribute of the nested `NL80211_NAN_FUNC_SRF`
/// (enum nl80211_nan_srf_attributes).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanSrfNla {
    Include,
    BloomFilter(Vec<u8>),
    BloomFilterIdx(u8),
    MacAddrs(Vec<[u8; ETH_ALEN]>),
    Other(DefaultNla),
}

impl Nla for Nl80211NanSrfNla {
    fn value_len(&self) -> usize {
        match self {
            Self::Include => 0,
            Self::BloomFilter(v) => v.len(),
            Self::BloomFilterIdx(_) => 1,
            // MAC entries: index kinds are ignored by the kernel.
            Self::MacAddrs(macs) => macs.iter().map(|_| ETH_ALEN + 4).sum(),
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        use netlink_packet_core::NLA_F_NESTED;
        match self {
            Self::Include => NL80211_NAN_SRF_INCLUDE,
            Self::BloomFilter(_) => NL80211_NAN_SRF_BF,
            Self::BloomFilterIdx(_) => NL80211_NAN_SRF_BF_IDX,
            // Nested list of MAC address entries.
            Self::MacAddrs(_) => NL80211_NAN_SRF_MAC_ADDRS | NLA_F_NESTED,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Include => (),
            Self::BloomFilter(v) => buffer[..v.len()].copy_from_slice(v),
            Self::BloomFilterIdx(d) => buffer[0] = *d,
            Self::MacAddrs(macs) => {
                let nlas: Vec<DefaultNla> = macs
                    .iter()
                    .enumerate()
                    .map(|(index, mac)| {
                        DefaultNla::new(index as u16 + 1, mac.to_vec())
                    })
                    .collect();
                nlas.as_slice().emit(buffer);
            }
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanSrfNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_SRF_INCLUDE => Self::Include,
            NL80211_NAN_SRF_BF => Self::BloomFilter(payload.to_vec()),
            NL80211_NAN_SRF_BF_IDX => {
                let err_msg = format!(
                    "Invalid NL80211_NAN_SRF_BF_IDX value {payload:?}"
                );
                Self::BloomFilterIdx(parse_u8(payload).context(err_msg)?)
            }
            NL80211_NAN_SRF_MAC_ADDRS => {
                let mut macs = Vec::new();
                for mac_nla in NlasIterator::new(payload) {
                    let mac_nla = &mac_nla.context(
                        "Invalid NL80211_NAN_SRF_MAC_ADDRS",
                    )?;
                    let v = mac_nla.value();
                    if v.len() != ETH_ALEN {
                        return Err(format!(
                            "Invalid length of NL80211_NAN_SRF_MAC_ADDRS \
                             entry, expected length {ETH_ALEN} got {v:?}"
                        )
                        .into());
                    }
                    let mut mac = [0u8; ETH_ALEN];
                    mac.copy_from_slice(v);
                    macs.push(mac);
                }
                Self::MacAddrs(macs)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

impl Nl80211NanSrf {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla = &nla.context("Invalid NL80211_NAN_FUNC_SRF")?;
            match Nl80211NanSrfNla::parse(nla)? {
                Nl80211NanSrfNla::Include => ret.include = true,
                Nl80211NanSrfNla::BloomFilter(v) => {
                    ret.bloom_filter = Some(v)
                }
                Nl80211NanSrfNla::BloomFilterIdx(v) => {
                    ret.bloom_filter_idx = Some(v)
                }
                Nl80211NanSrfNla::MacAddrs(v) => ret.mac_addrs = v,
                Nl80211NanSrfNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }

    fn to_nlas(&self) -> Vec<Nl80211NanSrfNla> {
        let mut ret = Vec::new();
        if self.include {
            ret.push(Nl80211NanSrfNla::Include);
        }
        if let Some(bf) = &self.bloom_filter {
            ret.push(Nl80211NanSrfNla::BloomFilter(bf.clone()));
        }
        if let Some(idx) = self.bloom_filter_idx {
            ret.push(Nl80211NanSrfNla::BloomFilterIdx(idx));
        }
        if !self.mac_addrs.is_empty() {
            ret.push(Nl80211NanSrfNla::MacAddrs(self.mac_addrs.clone()));
        }
        ret.extend(
            self.other
                .iter()
                .map(|nla| Nl80211NanSrfNla::Other(nla.clone())),
        );
        ret
    }
}

impl Nla for Nl80211NanSrf {
    fn value_len(&self) -> usize {
        self.to_nlas().as_slice().buffer_len()
    }

    fn kind(&self) -> u16 {
        netlink_packet_core::NLA_F_NESTED
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        self.to_nlas().as_slice().emit(buffer)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>> for Nl80211NanSrf
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Self::parse(buf.value())
    }
}

/// Child attribute of the nested `NL80211_ATTR_NAN_FUNC`
/// (enum nl80211_nan_func_attributes).
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum Nl80211NanFuncNla {
    Type(u8),
    ServiceId([u8; NL80211_NAN_FUNC_SERVICE_ID_LEN]),
    PublishType(u8),
    PublishBcast,
    SubscribeActive,
    FollowUpId(u8),
    FollowUpReqId(u8),
    FollowUpDest([u8; ETH_ALEN]),
    CloseRange,
    Ttl(u32),
    ServiceInfo(Vec<u8>),
    Srf(Box<Nl80211NanSrf>),
    RxMatchFilter(Nl80211NanMatchFilter),
    TxMatchFilter(Nl80211NanMatchFilter),
    InstanceId(u8),
    TermReason(u8),
    Other(DefaultNla),
}

fn parse_error(kind: u16, payload: &[u8]) -> String {
    format!("Invalid NAN function attribute {kind} value {payload:?}")
}

impl Nla for Nl80211NanFuncNla {
    fn value_len(&self) -> usize {
        match self {
            Self::Type(_)
            | Self::PublishType(_)
            | Self::FollowUpId(_)
            | Self::FollowUpReqId(_)
            | Self::InstanceId(_)
            | Self::TermReason(_) => 1,
            Self::Ttl(_) => 4,
            Self::ServiceId(_) => NL80211_NAN_FUNC_SERVICE_ID_LEN,
            Self::FollowUpDest(_) => ETH_ALEN,
            Self::PublishBcast
            | Self::SubscribeActive
            | Self::CloseRange => 0,
            Self::ServiceInfo(v) => v.len(),
            Self::Srf(srf) => srf.value_len(),
            Self::RxMatchFilter(filter) | Self::TxMatchFilter(filter) => {
                filter.value_len()
            }
            Self::Other(v) => v.value_len(),
        }
    }

    fn kind(&self) -> u16 {
        use netlink_packet_core::NLA_F_NESTED;
        match self {
            Self::Type(_) => NL80211_NAN_FUNC_TYPE,
            Self::ServiceId(_) => NL80211_NAN_FUNC_SERVICE_ID,
            Self::PublishType(_) => NL80211_NAN_FUNC_PUBLISH_TYPE,
            Self::PublishBcast => NL80211_NAN_FUNC_PUBLISH_BCAST,
            Self::SubscribeActive => NL80211_NAN_FUNC_SUBSCRIBE_ACTIVE,
            Self::FollowUpId(_) => NL80211_NAN_FUNC_FOLLOW_UP_ID,
            Self::FollowUpReqId(_) => NL80211_NAN_FUNC_FOLLOW_UP_REQ_ID,
            Self::FollowUpDest(_) => NL80211_NAN_FUNC_FOLLOW_UP_DEST,
            Self::CloseRange => NL80211_NAN_FUNC_CLOSE_RANGE,
            Self::Ttl(_) => NL80211_NAN_FUNC_TTL,
            Self::ServiceInfo(_) => NL80211_NAN_FUNC_SERVICE_INFO,
            Self::Srf(_) => NL80211_NAN_FUNC_SRF | NLA_F_NESTED,
            Self::RxMatchFilter(_) => {
                NL80211_NAN_FUNC_RX_MATCH_FILTER | NLA_F_NESTED
            }
            Self::TxMatchFilter(_) => {
                NL80211_NAN_FUNC_TX_MATCH_FILTER | NLA_F_NESTED
            }
            Self::InstanceId(_) => NL80211_NAN_FUNC_INSTANCE_ID,
            Self::TermReason(_) => NL80211_NAN_FUNC_TERM_REASON,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        match self {
            Self::Type(d) | Self::PublishType(d) => buffer[0] = *d,
            Self::FollowUpId(d)
            | Self::FollowUpReqId(d)
            | Self::InstanceId(d)
            | Self::TermReason(d) => buffer[0] = *d,
            Self::Ttl(d) => write_u32(buffer, *d),
            Self::ServiceId(d) => {
                buffer[..NL80211_NAN_FUNC_SERVICE_ID_LEN].copy_from_slice(d);
            }
            Self::FollowUpDest(d) => buffer[..ETH_ALEN].copy_from_slice(d),
            Self::PublishBcast
            | Self::SubscribeActive
            | Self::CloseRange => (),
            Self::ServiceInfo(v) => buffer[..v.len()].copy_from_slice(v),
            Self::Srf(srf) => srf.emit_value(buffer),
            Self::RxMatchFilter(filter)
            | Self::TxMatchFilter(filter) => filter.emit_value(buffer),
            Self::Other(v) => v.emit_value(buffer),
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanFuncNla
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_NAN_FUNC_TYPE => Self::Type(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_SERVICE_ID => {
                if payload.len() != NL80211_NAN_FUNC_SERVICE_ID_LEN {
                    return Err(format!(
                        "Invalid length of NL80211_NAN_FUNC_SERVICE_ID, \
                         expected length \
                         {NL80211_NAN_FUNC_SERVICE_ID_LEN} got {payload:?}"
                    )
                    .into());
                }
                let mut service_id = [0u8; NL80211_NAN_FUNC_SERVICE_ID_LEN];
                service_id.copy_from_slice(payload);
                Self::ServiceId(service_id)
            }
            NL80211_NAN_FUNC_PUBLISH_TYPE => Self::PublishType(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_PUBLISH_BCAST => Self::PublishBcast,
            NL80211_NAN_FUNC_SUBSCRIBE_ACTIVE => Self::SubscribeActive,
            NL80211_NAN_FUNC_FOLLOW_UP_ID => Self::FollowUpId(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_FOLLOW_UP_REQ_ID => Self::FollowUpReqId(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_FOLLOW_UP_DEST => {
                if payload.len() != ETH_ALEN {
                    return Err(format!(
                        "Invalid length of NL80211_NAN_FUNC_FOLLOW_UP_\
                         DEST, expected length {ETH_ALEN} got {payload:?}"
                    )
                    .into());
                }
                let mut dest = [0u8; ETH_ALEN];
                dest.copy_from_slice(payload);
                Self::FollowUpDest(dest)
            }
            NL80211_NAN_FUNC_CLOSE_RANGE => Self::CloseRange,
            NL80211_NAN_FUNC_TTL => Self::Ttl(
                parse_u32(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_SERVICE_INFO => {
                Self::ServiceInfo(payload.to_vec())
            }
            NL80211_NAN_FUNC_SRF => {
                Self::Srf(Box::new(Nl80211NanSrf::parse(payload)?))
            }
            NL80211_NAN_FUNC_RX_MATCH_FILTER => {
                Self::RxMatchFilter(Nl80211NanMatchFilter::parse(payload)?)
            }
            NL80211_NAN_FUNC_TX_MATCH_FILTER => {
                Self::TxMatchFilter(Nl80211NanMatchFilter::parse(payload)?)
            }
            NL80211_NAN_FUNC_INSTANCE_ID => Self::InstanceId(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            NL80211_NAN_FUNC_TERM_REASON => Self::TermReason(
                parse_u8(payload).context(parse_error(buf.kind(), payload))?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

impl Nl80211NanFunction {
    /// Build a function description from its typed child attributes.
    pub(crate) fn from_nlas(nlas: &[Nl80211NanFuncNla]) -> Self {
        let mut ret = Self::default();
        for attr in nlas {
            match attr {
                Nl80211NanFuncNla::Type(v) => {
                    ret.func_type = Some(Nl80211NanFunctionType::from(*v))
                }
                Nl80211NanFuncNla::ServiceId(v) => ret.service_id = Some(*v),
                Nl80211NanFuncNla::PublishType(v) => {
                    ret.publish_type =
                        Some(Nl80211NanPublishType::from_bits_retain(*v))
                }
                Nl80211NanFuncNla::PublishBcast => ret.publish_bcast = true,
                Nl80211NanFuncNla::SubscribeActive => {
                    ret.subscribe_active = true
                }
                Nl80211NanFuncNla::FollowUpId(v) => {
                    ret.follow_up_id = Some(*v)
                }
                Nl80211NanFuncNla::FollowUpReqId(v) => {
                    ret.follow_up_req_id = Some(*v)
                }
                Nl80211NanFuncNla::FollowUpDest(v) => {
                    ret.follow_up_dest = Some(*v)
                }
                Nl80211NanFuncNla::CloseRange => ret.close_range = true,
                Nl80211NanFuncNla::Ttl(v) => ret.ttl = Some(*v),
                Nl80211NanFuncNla::ServiceInfo(v) => {
                    ret.service_info = Some(v.clone())
                }
                Nl80211NanFuncNla::Srf(v) => ret.srf = Some((**v).clone()),
                Nl80211NanFuncNla::RxMatchFilter(v) => {
                    ret.rx_match_filter = Some(v.clone())
                }
                Nl80211NanFuncNla::TxMatchFilter(v) => {
                    ret.tx_match_filter = Some(v.clone())
                }
                Nl80211NanFuncNla::InstanceId(v) => {
                    ret.instance_id = Some(*v)
                }
                Nl80211NanFuncNla::TermReason(v) => {
                    ret.term_reason = Some(Nl80211NanTermReason::from(*v))
                }
                Nl80211NanFuncNla::Other(nla) => ret.other.push(nla.clone()),
            }
        }
        ret
    }

    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla =
                &nla.context("Invalid NL80211_ATTR_NAN_FUNC")?;
            match Nl80211NanFuncNla::parse(nla)? {
                Nl80211NanFuncNla::Type(v) => {
                    ret.func_type = Some(Nl80211NanFunctionType::from(v))
                }
                Nl80211NanFuncNla::ServiceId(v) => ret.service_id = Some(v),
                Nl80211NanFuncNla::PublishType(v) => {
                    ret.publish_type =
                        Some(Nl80211NanPublishType::from_bits_retain(v))
                }
                Nl80211NanFuncNla::PublishBcast => ret.publish_bcast = true,
                Nl80211NanFuncNla::SubscribeActive => {
                    ret.subscribe_active = true
                }
                Nl80211NanFuncNla::FollowUpId(v) => ret.follow_up_id = Some(v),
                Nl80211NanFuncNla::FollowUpReqId(v) => {
                    ret.follow_up_req_id = Some(v)
                }
                Nl80211NanFuncNla::FollowUpDest(v) => {
                    ret.follow_up_dest = Some(v)
                }
                Nl80211NanFuncNla::CloseRange => ret.close_range = true,
                Nl80211NanFuncNla::Ttl(v) => ret.ttl = Some(v),
                Nl80211NanFuncNla::ServiceInfo(v) => {
                    ret.service_info = Some(v)
                }
                Nl80211NanFuncNla::Srf(v) => ret.srf = Some(*v),
                Nl80211NanFuncNla::RxMatchFilter(v) => {
                    ret.rx_match_filter = Some(v)
                }
                Nl80211NanFuncNla::TxMatchFilter(v) => {
                    ret.tx_match_filter = Some(v)
                }
                Nl80211NanFuncNla::InstanceId(v) => ret.instance_id = Some(v),
                Nl80211NanFuncNla::TermReason(v) => {
                    ret.term_reason = Some(Nl80211NanTermReason::from(v))
                }
                Nl80211NanFuncNla::Other(nla) => ret.other.push(nla),
            }
        }
        Ok(ret)
    }

    pub(crate) fn to_nlas(&self) -> Vec<Nl80211NanFuncNla> {
        let mut ret = Vec::new();
        if let Some(v) = self.func_type {
            ret.push(Nl80211NanFuncNla::Type(v.into()));
        }
        if let Some(v) = &self.service_id {
            ret.push(Nl80211NanFuncNla::ServiceId(*v));
        }
        if let Some(v) = self.publish_type {
            ret.push(Nl80211NanFuncNla::PublishType(v.bits()));
        }
        if self.publish_bcast {
            ret.push(Nl80211NanFuncNla::PublishBcast);
        }
        if self.subscribe_active {
            ret.push(Nl80211NanFuncNla::SubscribeActive);
        }
        if let Some(v) = self.follow_up_id {
            ret.push(Nl80211NanFuncNla::FollowUpId(v));
        }
        if let Some(v) = self.follow_up_req_id {
            ret.push(Nl80211NanFuncNla::FollowUpReqId(v));
        }
        if let Some(v) = &self.follow_up_dest {
            ret.push(Nl80211NanFuncNla::FollowUpDest(*v));
        }
        if self.close_range {
            ret.push(Nl80211NanFuncNla::CloseRange);
        }
        if let Some(v) = self.ttl {
            ret.push(Nl80211NanFuncNla::Ttl(v));
        }
        if let Some(v) = &self.service_info {
            ret.push(Nl80211NanFuncNla::ServiceInfo(v.clone()));
        }
        if let Some(srf) = &self.srf {
            ret.push(Nl80211NanFuncNla::Srf(Box::new(srf.clone())));
        }
        if let Some(v) = &self.rx_match_filter {
            ret.push(Nl80211NanFuncNla::RxMatchFilter(v.clone()));
        }
        if let Some(v) = &self.tx_match_filter {
            ret.push(Nl80211NanFuncNla::TxMatchFilter(v.clone()));
        }
        if let Some(v) = self.instance_id {
            ret.push(Nl80211NanFuncNla::InstanceId(v));
        }
        if let Some(v) = self.term_reason {
            ret.push(Nl80211NanFuncNla::TermReason(v.into()));
        }
        ret.extend(
            self.other
                .iter()
                .map(|nla| Nl80211NanFuncNla::Other(nla.clone())),
        );
        ret
    }
}

impl From<&Nl80211NanFunction> for Vec<Nl80211NanFuncNla> {
    fn from(value: &Nl80211NanFunction) -> Self {
        value.to_nlas()
    }
}

/// A NAN function description, carried as the nested `NL80211_ATTR_NAN_FUNC`
/// attribute of `NL80211_CMD_ADD_NAN_FUNCTION` requests, of their reply
/// (instance ID + cookie) and of the legacy `NL80211_CMD_NAN_MATCH` /
/// function-termination events.
///
/// All fields are optional on decode because events carry partial functions
/// (e.g. a local match function carries only its instance ID); the request
/// builders enforce what `ADD_NAN_FUNCTION` requires.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanFunction {
    /// `NL80211_NAN_FUNC_TYPE`.
    pub func_type: Option<Nl80211NanFunctionType>,
    /// `NL80211_NAN_FUNC_SERVICE_ID`: six-byte service ID hash.
    pub service_id: Option<[u8; NL80211_NAN_FUNC_SERVICE_ID_LEN]>,
    /// `NL80211_NAN_FUNC_PUBLISH_TYPE`, publish functions only.
    pub publish_type: Option<Nl80211NanPublishType>,
    /// `NL80211_NAN_FUNC_PUBLISH_BCAST`: send the solicited publish SDF to
    /// the NAN broadcast address.
    pub publish_bcast: bool,
    /// `NL80211_NAN_FUNC_SUBSCRIBE_ACTIVE`: active subscribe.
    pub subscribe_active: bool,
    /// `NL80211_NAN_FUNC_FOLLOW_UP_ID`: own instance ID of the follow-up.
    pub follow_up_id: Option<u8>,
    /// `NL80211_NAN_FUNC_FOLLOW_UP_REQ_ID`: requester instance ID of the
    /// follow-up.
    pub follow_up_req_id: Option<u8>,
    /// `NL80211_NAN_FUNC_FOLLOW_UP_DEST`: recipient of the follow-up SDF.
    pub follow_up_dest: Option<[u8; ETH_ALEN]>,
    /// `NL80211_NAN_FUNC_CLOSE_RANGE`: limit the function to close-range
    /// devices.
    pub close_range: bool,
    /// `NL80211_NAN_FUNC_TTL`: number of discovery windows this function
    /// stays active; absent means infinite.
    pub ttl: Option<u32>,
    /// `NL80211_NAN_FUNC_SERVICE_INFO`: service specific information bytes.
    pub service_info: Option<Vec<u8>>,
    /// `NL80211_NAN_FUNC_SRF`: the Service Response Filter.
    pub srf: Option<Nl80211NanSrf>,
    /// `NL80211_NAN_FUNC_RX_MATCH_FILTER`.
    pub rx_match_filter: Option<Nl80211NanMatchFilter>,
    /// `NL80211_NAN_FUNC_TX_MATCH_FILTER`.
    pub tx_match_filter: Option<Nl80211NanMatchFilter>,
    /// `NL80211_NAN_FUNC_INSTANCE_ID`: instance ID assigned by the device
    /// (never zero in kernel reports).
    pub instance_id: Option<u8>,
    /// `NL80211_NAN_FUNC_TERM_REASON`, termination events only.
    pub term_reason: Option<Nl80211NanTermReason>,
    /// Unknown / unmodelled attributes, preserved on decode and emitted
    /// back so future kernel additions round-trip.
    pub other: Vec<DefaultNla>,
}

impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>>
    for Nl80211NanFunction
{
    fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
        Self::parse(buf.value())
    }
}

// enum nl80211_nan_match_attributes.
const NL80211_NAN_MATCH_FUNC_LOCAL: u16 = 0;
const NL80211_NAN_MATCH_FUNC_PEER: u16 = 1;

/// The payload of the nested `NL80211_ATTR_NAN_MATCH` attribute of a
/// `NL80211_CMD_NAN_MATCH` event: the local function that matched and the
/// peer function that matched it.
///
/// Both sides are partial [`Nl80211NanFunction`]s: the kernel includes
/// only the local instance ID and the peer's type, instance ID and
/// service information.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211NanMatch {
    /// `NL80211_NAN_MATCH_FUNC_LOCAL`: our function that matched.
    pub local: Nl80211NanFunction,
    /// `NL80211_NAN_MATCH_FUNC_PEER`: the peer's matching function.
    pub peer: Nl80211NanFunction,
}

impl From<&Nl80211NanMatch> for Vec<(u16, Vec<Nl80211NanFuncNla>)> {
    fn from(value: &Nl80211NanMatch) -> Self {
        vec![
            (
                NL80211_NAN_MATCH_FUNC_LOCAL,
                value.local.to_nlas(),
            ),
            (NL80211_NAN_MATCH_FUNC_PEER, value.peer.to_nlas()),
        ]
    }
}

/// Child attribute of the nested `NL80211_ATTR_NAN_MATCH`
/// (enum nl80211_nan_match_attributes): a nested NAN function under
/// `FUNC_LOCAL` / `FUNC_PEER`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct Nl80211NanMatchFuncEntry {
    func_kind: u16,
    nlas: Vec<Nl80211NanFuncNla>,
}

impl Nla for Nl80211NanMatchFuncEntry {
    fn value_len(&self) -> usize {
        self.nlas.as_slice().buffer_len()
    }

    fn kind(&self) -> u16 {
        self.func_kind
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        self.nlas.as_slice().emit(buffer)
    }
}

impl Nl80211NanMatch {
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut ret = Self::default();
        for nla in NlasIterator::new(payload) {
            let nla = &nla.context("Invalid NL80211_ATTR_NAN_MATCH")?;
            match nla.kind() {
                NL80211_NAN_MATCH_FUNC_LOCAL => {
                    ret.local = Nl80211NanFunction::parse(nla.value())?;
                }
                NL80211_NAN_MATCH_FUNC_PEER => {
                    ret.peer = Nl80211NanFunction::parse(nla.value())?;
                }
                _ => {}
            }
        }
        Ok(ret)
    }

    pub(crate) fn to_nlas(&self) -> Vec<Nl80211NanMatchFuncEntry> {
        vec![
            Nl80211NanMatchFuncEntry {
                func_kind: NL80211_NAN_MATCH_FUNC_LOCAL
                    | netlink_packet_core::NLA_F_NESTED,
                nlas: self.local.to_nlas(),
            },
            Nl80211NanMatchFuncEntry {
                func_kind: NL80211_NAN_MATCH_FUNC_PEER
                    | netlink_packet_core::NLA_F_NESTED,
                nlas: self.peer.to_nlas(),
            },
        ]
    }
}
