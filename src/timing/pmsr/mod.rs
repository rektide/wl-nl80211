// SPDX-License-Identifier: MIT

//! Peer-measurement capability codecs; no active measurement API.
//!
//! AUTHORITY: the timing pin in [`super`], `torvalds/linux`
//! `df2908090cda368b01ff43709f51890076c56157`. UAPI `nl80211.h:7950-8321`
//! defines the envelopes and capabilities. `nl80211.c:2480-2702`,
//! `nl80211_send_pmsr_ftm_capa()` / `nl80211_send_pmsr_capa()`, defines the
//! actual advertisement widths, nesting, order and presence conditions.
//!
//! All modeled nests canonically emit WITHOUT `NLA_F_NESTED`, as that emitter
//! does. Parsing accepts either nesting-flag form, as other crate NLA codecs
//! do. Unknown attributes retain their payload and type flags; known nesting
//! flags normalize on emission. The NLA nested and network-byte-order flags
//! are mutually exclusive in Linux; this does not promise lossless re-emission
//! of invalid simultaneous flags through the underlying packet-core emitter.
//! Attribute lists preserve order, duplicates,
//! explicit zero values and absence; no default attributes are synthesized.
//!
//! The UAPI describes antenna counts as u32, but the pinned emitter uses u8
//! (`nl80211.c:2604-2612`). The antenna-count type retains either exact width;
//! emitter-derived fixtures use u8, and documented-shape fixtures use u32.
//! Role limits use PMSR IDs 6/7 INSIDE FTM role nests (`:2565-2567,2597-2599`),
//! not the unrelated FTM fields with those same numeric IDs. Separate role
//! and ranging-type schemas prevent these collisions and recursive decoding.

mod capability;
mod ftm;
mod role;

pub use self::capability::{Nl80211PmsrAttr, Nl80211PmsrTypeCapabilities};
pub use self::ftm::{Nl80211PmsrFtmAntennaCount, Nl80211PmsrFtmCapabilityAttr};
pub use self::role::{
    Nl80211PmsrFtmRangingTypeCapabilityAttr, Nl80211PmsrFtmRoleCapabilityAttr,
};

use netlink_packet_core::{
    DecodeError, ErrorContext, NlaBuffer, NlasIterator, Parseable,
};

pub(crate) fn parse_nlas<T>(
    payload: &[u8],
    context: &'static str,
) -> Result<Vec<T>, DecodeError>
where
    for<'a> T: Parseable<NlaBuffer<&'a [u8]>>,
{
    NlasIterator::new(payload)
        .map(|nla| T::parse(&nla.context(context)?).context(context))
        .collect()
}

fn flag<T>(payload: &[u8], value: T) -> Result<T, DecodeError> {
    if payload.is_empty() {
        Ok(value)
    } else {
        Err(
            format!("PMSR capability flag has nonempty payload {payload:?}")
                .into(),
        )
    }
}
