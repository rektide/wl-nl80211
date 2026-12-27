// SPDX-License-Identifier: MIT

use netlink_packet_core::Nla;

use super::{build_message, validate_ifname};
use crate::{
    ETH_ALEN, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Iftype,
    Nl80211Message, Nl80211TxPowerSetting,
};

/// User-facing configuration of a wireless interface.
///
/// Mirrors the `NL80211_CMD_GET_INTERFACE` reply and can be built again for
/// `NL80211_CMD_SET_INTERFACE`, `NL80211_CMD_NEW_INTERFACE`,
/// `NL80211_CMD_SET_WIPHY` (transmit power) and
/// `NL80211_CMD_GET_INTERFACE`.
///
/// The [`From`] conversions into `Nl80211IfaceParsed` are intentionally
/// permissive and infallible so partial attribute lists can be projected
/// without error (ignoring the message command, collapsing repeated attributes
/// last-wins, and dropping unmodeled attributes). Callers that need strict
/// `NL80211_CMD_NEW_INTERFACE` payload validation while retaining access to
/// the original message and unknown attributes should use [`Nl80211IfaceRow`]
/// (structural checks) and [`Nl80211IfaceIdentity`] (complete kernel
/// identity profile).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211IfaceParsed {
    pub if_index: Option<u32>,
    pub if_name: Option<String>,
    pub wiphy: Option<u32>,
    pub iftype: Option<Nl80211Iftype>,
    pub mac: Option<[u8; ETH_ALEN]>,
    pub tx_power_setting: Option<Nl80211TxPowerSetting>,
    /// Transmit power level in mBm (`NL80211_ATTR_WIPHY_TX_POWER_LEVEL`).
    pub tx_power_level: Option<u32>,
    pub use_4addr: Option<bool>,
    pub wdev: Option<u64>,
    pub generation: Option<u32>,
}

impl Nl80211IfaceParsed {
    /// Build a single netlink message for `cmd`.
    pub fn build(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Nl80211Message, Nl80211Error> {
        let mut messages = self.build_messages(cmd)?;
        Ok(messages.remove(0))
    }

    /// Build the netlink message(s) for `cmd`.
    pub fn build_messages(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Vec<Nl80211Message>, Nl80211Error> {
        let attributes = self.build_attributes(cmd)?;
        Ok(vec![build_message(cmd, attributes)?])
    }

    fn build_attributes(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Vec<Nl80211Attr>, Nl80211Error> {
        if let Some(if_name) = self.if_name.as_deref() {
            validate_ifname("if_name", if_name)?;
        }

        let mut attributes = Vec::new();
        match cmd {
            Nl80211Command::GetInterface => {
                attributes.push(self.target_wdev_or_ifindex()?);
            }
            Nl80211Command::SetInterface => {
                attributes.push(self.target_wdev_or_ifindex()?);
                if let Some(iftype) = self.iftype {
                    attributes.push(Nl80211Attr::Iftype(iftype));
                }
                if let Some(use_4addr) = self.use_4addr {
                    attributes.push(Nl80211Attr::Use4Addr(use_4addr));
                }
            }
            Nl80211Command::NewInterface => {
                let wiphy = self.wiphy.ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`wiphy` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                let if_name = self.if_name.as_ref().ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`if_name` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                let iftype = self.iftype.ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`iftype` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                attributes.push(Nl80211Attr::Wiphy(wiphy));
                attributes.push(Nl80211Attr::IfName(if_name.clone()));
                attributes.push(Nl80211Attr::Iftype(iftype));
                if let Some(use_4addr) = self.use_4addr {
                    attributes.push(Nl80211Attr::Use4Addr(use_4addr));
                }
                if let Some(mac) = self.mac {
                    attributes.push(Nl80211Attr::Mac(mac));
                }
            }
            Nl80211Command::SetWiphy => {
                attributes.push(self.tx_power_target()?);
                match (self.tx_power_setting, self.tx_power_level) {
                    (Some(setting), Some(level)) => {
                        attributes
                            .push(Nl80211Attr::WiphyTxPowerSetting(setting));
                        if setting != Nl80211TxPowerSetting::Automatic {
                            attributes
                                .push(Nl80211Attr::WiphyTxPowerLevel(level));
                        }
                    }
                    (Some(Nl80211TxPowerSetting::Automatic), None) => {
                        attributes.push(Nl80211Attr::WiphyTxPowerSetting(
                            Nl80211TxPowerSetting::Automatic,
                        ));
                    }
                    (Some(setting), None) => {
                        return Err(Nl80211Error::invalid_input(format!(
                            "`tx_power_level` is required for transmit power \
                             setting {setting:?}"
                        )));
                    }
                    (None, Some(level)) => {
                        attributes.push(Nl80211Attr::WiphyTxPowerSetting(
                            Nl80211TxPowerSetting::Fixed,
                        ));
                        attributes.push(Nl80211Attr::WiphyTxPowerLevel(level));
                    }
                    (None, None) => {
                        return Err(Nl80211Error::invalid_input(
                            "`tx_power_setting` or `tx_power_level` is \
                             required for `NL80211_CMD_SET_WIPHY`",
                        ));
                    }
                }
            }
            _ => {
                return Err(Nl80211Error::invalid_input(format!(
                    "`Nl80211IfaceParsed` can not build `{cmd:?}`"
                )));
            }
        }

        attributes.sort_unstable_by_key(|attr| attr.kind_bare());
        Ok(attributes)
    }

    fn target_wdev_or_ifindex(&self) -> Result<Nl80211Attr, Nl80211Error> {
        if let Some(if_index) = self.if_index {
            Ok(Nl80211Attr::IfIndex(if_index))
        } else if let Some(wdev) = self.wdev {
            Ok(Nl80211Attr::Wdev(wdev))
        } else {
            Err(Nl80211Error::invalid_input(
                "`if_index` or `wdev` is required to address an interface",
            ))
        }
    }

    fn tx_power_target(&self) -> Result<Nl80211Attr, Nl80211Error> {
        if self.if_index.is_some() || self.wdev.is_some() {
            self.target_wdev_or_ifindex()
        } else if let Some(wiphy) = self.wiphy {
            Ok(Nl80211Attr::Wiphy(wiphy))
        } else {
            Err(Nl80211Error::invalid_input(
                "`if_index`, `wdev` or `wiphy` is required to set transmit \
                 power",
            ))
        }
    }
}

impl From<&[Nl80211Attr]> for Nl80211IfaceParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211Attr::IfIndex(v) => ret.if_index = Some(*v),
                Nl80211Attr::IfName(v) => ret.if_name = Some(v.clone()),
                Nl80211Attr::Wiphy(v) => ret.wiphy = Some(*v),
                Nl80211Attr::Iftype(v) => ret.iftype = Some(*v),
                Nl80211Attr::Mac(v) => ret.mac = Some(*v),
                Nl80211Attr::WiphyTxPowerSetting(v) => {
                    ret.tx_power_setting = Some(*v)
                }
                Nl80211Attr::WiphyTxPowerLevel(v) => {
                    ret.tx_power_level = Some(*v)
                }
                Nl80211Attr::Use4Addr(v) => ret.use_4addr = Some(*v),
                Nl80211Attr::Wdev(v) => ret.wdev = Some(*v),
                Nl80211Attr::Generation(v) => ret.generation = Some(*v),
                _ => {
                    log::debug!(
                        "Ignoring unsupported interface attribute {attr:?}"
                    );
                }
            }
        }
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211IfaceParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211IfaceParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211IfaceParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_GENERATION: u16 = 46;
const NL80211_ATTR_WDEV: u16 = 153;

#[derive(Clone, Copy)]
enum IdentityAttr {
    Wiphy,
    IfIndex,
    IfName,
    Iftype,
    Mac,
    Generation,
    Wdev,
}

impl IdentityAttr {
    const fn bit(self) -> u8 {
        match self {
            Self::Wiphy => 1 << 0,
            Self::IfIndex => 1 << 1,
            Self::IfName => 1 << 2,
            Self::Iftype => 1 << 3,
            Self::Mac => 1 << 4,
            Self::Generation => 1 << 5,
            Self::Wdev => 1 << 6,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Wiphy => "NL80211_ATTR_WIPHY",
            Self::IfIndex => "NL80211_ATTR_IFINDEX",
            Self::IfName => "NL80211_ATTR_IFNAME",
            Self::Iftype => "NL80211_ATTR_IFTYPE",
            Self::Mac => "NL80211_ATTR_MAC",
            Self::Generation => "NL80211_ATTR_GENERATION",
            Self::Wdev => "NL80211_ATTR_WDEV",
        }
    }

    const fn from_kind(kind: u16) -> Option<Self> {
        match kind {
            NL80211_ATTR_WIPHY => Some(Self::Wiphy),
            NL80211_ATTR_IFINDEX => Some(Self::IfIndex),
            NL80211_ATTR_IFNAME => Some(Self::IfName),
            NL80211_ATTR_IFTYPE => Some(Self::Iftype),
            NL80211_ATTR_MAC => Some(Self::Mac),
            NL80211_ATTR_GENERATION => Some(Self::Generation),
            NL80211_ATTR_WDEV => Some(Self::Wdev),
            _ => None,
        }
    }
}

/// Structurally validated view of an `NL80211_CMD_NEW_INTERFACE` message.
///
/// Unlike [`Nl80211IfaceParsed::from`], which is permissive and infallible,
/// `Nl80211IfaceRow` checks the raw [`Nl80211Message`] **before** projecting
/// into [`Nl80211IfaceParsed`] and retains direct access to the original
/// message and all of its attributes (including unmodeled or future top-level
/// NLAs such as `NL80211_ATTR_VIF_RADIO_MASK` and unfamiliar
/// [`Nl80211Iftype::Other`] values).
///
/// # Structural invariants
///
/// Enforced by [`Self::try_from_new_interface`] (and [`TryFrom`]):
///
/// - `message.cmd == Nl80211Command::NewInterface` (rejects unrelated commands
///   such as `NL80211_CMD_NAN_CLUSTER_JOINED` whose `NL80211_ATTR_MAC` holds a
///   cluster identifier rather than a local interface address).
/// - Each top-level identity attribute (`Wiphy`, `Wdev`, `Iftype`, `Mac`,
///   `Generation`, `IfIndex`, `IfName`) appears at most once; both identical
///   repeats and conflicting duplicates are rejected, as are malformed/unparsed
///   [`Nl80211Attr::Other`] entries carrying any of those attribute kinds.
/// - Present identity values are valid: `IfIndex` and `Wdev` are non-zero,
///   `IfName` is non-empty, shorter than `IFNAMSIZ` (16 bytes), and contains no
///   NUL byte, and `Iftype` is not [`Nl80211Iftype::Unspecified`].
///
/// # Profile-specific completeness
///
/// Structural validation intentionally leaves individual identity attributes
/// optional so callers targeting older kernels or custom policies can inspect
/// partial rows. Call [`Self::identity`] to additionally enforce the complete
/// Linux `nl80211_send_iface` identity profile (`WIPHY`, `WDEV`, `IFTYPE`,
/// `MAC`, `GENERATION`, and conditional `IFINDEX` + `IFNAME` pairing).
///
/// # Scope boundary
///
/// A valid `NEW_INTERFACE` row payload **never** by itself proves that an
/// interface was created by a solicited `NL80211_CMD_NEW_INTERFACE` request or
/// that an `NL80211_CMD_GET_INTERFACE` dump completed cleanly: Linux uses
/// `NL80211_CMD_NEW_INTERFACE` for dumps, direct lookups, notifications, and
/// creation replies alike. Request attribution and dump termination
/// (`NLM_F_DUMP_INTR`, `NLMSG_DONE`) must be verified at the netlink transport
/// layer.
///
/// # Example
///
/// ```
/// use wl_nl80211::{
///     Nl80211Attr, Nl80211Command, Nl80211IfaceRow, Nl80211Iftype,
///     Nl80211Message,
/// };
///
/// let msg = Nl80211Message::new(
///     Nl80211Command::NewInterface,
///     vec![
///         Nl80211Attr::Wiphy(3),
///         Nl80211Attr::Iftype(Nl80211Iftype::Nan),
///         Nl80211Attr::Wdev(0x3_0000_0001),
///         Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
///         Nl80211Attr::Generation(17),
///     ],
/// );
///
/// let row = Nl80211IfaceRow::try_from_new_interface(&msg)?;
/// let identity = row.identity()?;
/// assert_eq!(identity.wdev, 0x3_0000_0001);
/// assert!(identity.netdev.is_none());
/// assert_eq!(row.message(), &msg);
/// # Ok::<(), wl_nl80211::Nl80211Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nl80211IfaceRow<'a> {
    message: &'a Nl80211Message,
    parsed: Nl80211IfaceParsed,
}

impl<'a> Nl80211IfaceRow<'a> {
    /// Validate the structural invariants of an `NL80211_CMD_NEW_INTERFACE`
    /// message before projecting it into [`Nl80211IfaceParsed`].
    pub fn try_from_new_interface(
        message: &'a Nl80211Message,
    ) -> Result<Self, Nl80211Error> {
        if message.cmd != Nl80211Command::NewInterface {
            return Err(Nl80211Error::invalid_input(format!(
                "expected `NL80211_CMD_NEW_INTERFACE`, got `{:?}`",
                message.cmd
            )));
        }

        let mut seen_mask: u8 = 0;
        for attr in &message.attributes {
            let identity_attr = match attr {
                Nl80211Attr::Wiphy(_) => Some(IdentityAttr::Wiphy),
                Nl80211Attr::IfIndex(if_index) => {
                    if *if_index == 0 {
                        return Err(Nl80211Error::invalid_input(
                            "`if_index` must be non-zero in \
                             `NL80211_CMD_NEW_INTERFACE`",
                        ));
                    }
                    Some(IdentityAttr::IfIndex)
                }
                Nl80211Attr::IfName(if_name) => {
                    if if_name.is_empty() {
                        return Err(Nl80211Error::invalid_input(
                            "`if_name` must not be empty in \
                             `NL80211_CMD_NEW_INTERFACE`",
                        ));
                    }
                    validate_ifname("if_name", if_name)?;
                    Some(IdentityAttr::IfName)
                }
                Nl80211Attr::Iftype(iftype) => {
                    if *iftype == Nl80211Iftype::Unspecified {
                        return Err(Nl80211Error::invalid_input(
                            "`iftype` must not be \
                             `Nl80211Iftype::Unspecified` in \
                             `NL80211_CMD_NEW_INTERFACE`",
                        ));
                    }
                    Some(IdentityAttr::Iftype)
                }
                Nl80211Attr::Mac(_) => Some(IdentityAttr::Mac),
                Nl80211Attr::Generation(_) => Some(IdentityAttr::Generation),
                Nl80211Attr::Wdev(wdev) => {
                    if *wdev == 0 {
                        return Err(Nl80211Error::invalid_input(
                            "`wdev` must be non-zero in \
                             `NL80211_CMD_NEW_INTERFACE`",
                        ));
                    }
                    Some(IdentityAttr::Wdev)
                }
                Nl80211Attr::Other(nla) => {
                    if let Some(identity_attr) =
                        IdentityAttr::from_kind(nla.kind_bare())
                    {
                        return Err(Nl80211Error::invalid_input(format!(
                            "malformed or unparsed `{}` attribute in \
                             `NL80211_CMD_NEW_INTERFACE`",
                            identity_attr.name()
                        )));
                    }
                    None
                }
                _ => None,
            };

            if let Some(identity_attr) = identity_attr {
                let bit = identity_attr.bit();
                if seen_mask & bit != 0 {
                    return Err(Nl80211Error::invalid_input(format!(
                        "duplicate `{}` attribute in \
                         `NL80211_CMD_NEW_INTERFACE`",
                        identity_attr.name()
                    )));
                }
                seen_mask |= bit;
            }
        }

        Ok(Self {
            message,
            parsed: Nl80211IfaceParsed::from(message),
        })
    }

    /// Return the original unmodified [`Nl80211Message`], including any
    /// unmodeled or future attributes.
    pub fn message(&self) -> &'a Nl80211Message {
        self.message
    }

    /// Return the raw top-level attribute slice of the original message.
    pub fn attributes(&self) -> &'a [Nl80211Attr] {
        &self.message.attributes
    }

    /// Return the projected [`Nl80211IfaceParsed`] view.
    pub fn parsed(&self) -> &Nl80211IfaceParsed {
        &self.parsed
    }

    /// Consume this checked view and return the projected
    /// [`Nl80211IfaceParsed`].
    pub fn into_parsed(self) -> Nl80211IfaceParsed {
        self.parsed
    }

    /// Validate the complete Linux `nl80211_send_iface` identity profile on
    /// this row.
    ///
    /// Unlike [`Self::try_from_new_interface`], this method enforces
    /// profile-specific completeness rules:
    ///
    /// - `WIPHY`, `WDEV`, `IFTYPE`, `MAC`, and `GENERATION` must all be
    ///   present.
    /// - Known non-netdev interface types ([`Nl80211Iftype::Nan`],
    ///   [`Nl80211Iftype::P2pDevice`], [`Nl80211Iftype::Pd`]) must omit both
    ///   `IFINDEX` and `IFNAME`.
    /// - Known netdev-backed interface types (such as
    ///   [`Nl80211Iftype::Station`] and [`Nl80211Iftype::NanData`]) must carry
    ///   both `IFINDEX` and `IFNAME`.
    /// - Unfamiliar [`Nl80211Iftype::Other`] values are accepted as long as
    ///   `IFINDEX` and `IFNAME` are either both present or both absent.
    pub fn identity(&self) -> Result<Nl80211IfaceIdentity<'a>, Nl80211Error> {
        let wiphy = self.parsed.wiphy.ok_or_else(|| {
            Nl80211Error::invalid_input(
                "missing `NL80211_ATTR_WIPHY` in `NL80211_CMD_NEW_INTERFACE`",
            )
        })?;
        let wdev = self.parsed.wdev.ok_or_else(|| {
            Nl80211Error::invalid_input(
                "missing `NL80211_ATTR_WDEV` in `NL80211_CMD_NEW_INTERFACE`",
            )
        })?;
        let iftype = self.parsed.iftype.ok_or_else(|| {
            Nl80211Error::invalid_input(
                "missing `NL80211_ATTR_IFTYPE` in `NL80211_CMD_NEW_INTERFACE`",
            )
        })?;
        let mac = self.parsed.mac.ok_or_else(|| {
            Nl80211Error::invalid_input(
                "missing `NL80211_ATTR_MAC` in `NL80211_CMD_NEW_INTERFACE`",
            )
        })?;
        let generation = self.parsed.generation.ok_or_else(|| {
            Nl80211Error::invalid_input(
                "missing `NL80211_ATTR_GENERATION` in \
                 `NL80211_CMD_NEW_INTERFACE`",
            )
        })?;

        let if_name =
            self.message.attributes.iter().find_map(|attr| match attr {
                Nl80211Attr::IfName(name) => Some(name.as_str()),
                _ => None,
            });

        let netdev = match (self.parsed.if_index, if_name) {
            (Some(if_index), Some(if_name)) => {
                Some(Nl80211IfaceNetdev { if_index, if_name })
            }
            (None, None) => None,
            (Some(_), None) => {
                return Err(Nl80211Error::invalid_input(
                    "`NL80211_ATTR_IFINDEX` requires `NL80211_ATTR_IFNAME` in \
                     `NL80211_CMD_NEW_INTERFACE`",
                ));
            }
            (None, Some(_)) => {
                return Err(Nl80211Error::invalid_input(
                    "`NL80211_ATTR_IFNAME` requires `NL80211_ATTR_IFINDEX` in \
                     `NL80211_CMD_NEW_INTERFACE`",
                ));
            }
        };

        match iftype {
            Nl80211Iftype::Nan
            | Nl80211Iftype::P2pDevice
            | Nl80211Iftype::Pd => {
                if netdev.is_some() {
                    return Err(Nl80211Error::invalid_input(format!(
                        "non-netdev interface type `{iftype:?}` must not \
                         carry `NL80211_ATTR_IFINDEX` or `NL80211_ATTR_IFNAME`"
                    )));
                }
            }
            Nl80211Iftype::Adhoc
            | Nl80211Iftype::Station
            | Nl80211Iftype::Ap
            | Nl80211Iftype::ApVlan
            | Nl80211Iftype::Wds
            | Nl80211Iftype::Monitor
            | Nl80211Iftype::MeshPoint
            | Nl80211Iftype::P2pClient
            | Nl80211Iftype::P2pGo
            | Nl80211Iftype::Ocb
            | Nl80211Iftype::NanData => {
                if netdev.is_none() {
                    return Err(Nl80211Error::invalid_input(format!(
                        "netdev interface type `{iftype:?}` requires both \
                         `NL80211_ATTR_IFINDEX` and `NL80211_ATTR_IFNAME`"
                    )));
                }
            }
            Nl80211Iftype::Unspecified => {
                return Err(Nl80211Error::invalid_input(
                    "`iftype` must not be `Nl80211Iftype::Unspecified` in \
                     `NL80211_CMD_NEW_INTERFACE`",
                ));
            }
            _ => {}
        }

        Ok(Nl80211IfaceIdentity {
            wiphy,
            wdev,
            iftype,
            mac,
            generation,
            netdev,
            message: self.message,
        })
    }
}

impl<'a> TryFrom<&'a Nl80211Message> for Nl80211IfaceRow<'a> {
    type Error = Nl80211Error;

    fn try_from(message: &'a Nl80211Message) -> Result<Self, Self::Error> {
        Self::try_from_new_interface(message)
    }
}

/// Network device identity (`NL80211_ATTR_IFINDEX` + `NL80211_ATTR_IFNAME`)
/// attached to netdev-backed wireless interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nl80211IfaceNetdev<'a> {
    pub if_index: u32,
    pub if_name: &'a str,
}

/// Complete Linux `nl80211_send_iface` identity validated from an
/// [`Nl80211IfaceRow`].
///
/// This type captures the **profile-specific** completeness check matching
/// Linux `nl80211_send_iface` (`WIPHY`, `WDEV`, `IFTYPE`, `MAC`, `GENERATION`,
/// and conditional `IFINDEX` + `IFNAME` pairing) while keeping the original
/// [`Nl80211Message`] accessible via [`Self::message`] and
/// [`Self::attributes`].
///
/// Callers targeting older kernels that omit fields such as `GENERATION`, or
/// applying custom per-iftype policies, should validate structurally with
/// [`Nl80211IfaceRow::try_from_new_interface`] instead.
///
/// As with [`Nl80211IfaceRow`], a complete row payload never by itself proves
/// solicited interface creation or a finished interface dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nl80211IfaceIdentity<'a> {
    pub wiphy: u32,
    pub wdev: u64,
    pub iftype: Nl80211Iftype,
    pub mac: [u8; ETH_ALEN],
    pub generation: u32,
    pub netdev: Option<Nl80211IfaceNetdev<'a>>,
    message: &'a Nl80211Message,
}

impl<'a> Nl80211IfaceIdentity<'a> {
    /// Validate both structural invariants and the complete Linux
    /// `nl80211_send_iface` identity profile in one step.
    pub fn try_from_new_interface(
        message: &'a Nl80211Message,
    ) -> Result<Self, Nl80211Error> {
        Nl80211IfaceRow::try_from_new_interface(message)?.identity()
    }

    /// Return the original unmodified [`Nl80211Message`], including any
    /// unmodeled or future attributes.
    pub fn message(&self) -> &'a Nl80211Message {
        self.message
    }

    /// Return the raw top-level attribute slice of the original message.
    pub fn attributes(&self) -> &'a [Nl80211Attr] {
        &self.message.attributes
    }
}

impl<'a> TryFrom<&'a Nl80211Message> for Nl80211IfaceIdentity<'a> {
    type Error = Nl80211Error;

    fn try_from(message: &'a Nl80211Message) -> Result<Self, Self::Error> {
        Self::try_from_new_interface(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorKind, Nl80211Iftype};

    #[test]
    fn parse_and_build_set_interface() {
        let attrs = vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::IfName("wlan0".to_string()),
            Nl80211Attr::Iftype(Nl80211Iftype::Station),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::WiphyTxPowerLevel(2000),
            Nl80211Attr::Use4Addr(true),
            Nl80211Attr::Wdev(0x17_0000_0001),
            Nl80211Attr::Wiphy(3),
        ];
        let parsed = Nl80211IfaceParsed::from(attrs.clone());
        assert_eq!(parsed.if_index, Some(7));
        assert_eq!(parsed.if_name.as_deref(), Some("wlan0"));
        assert_eq!(parsed.iftype, Some(Nl80211Iftype::Station));
        assert_eq!(parsed.tx_power_level, Some(2000));
        assert_eq!(parsed.use_4addr, Some(true));

        let msg = parsed.build(Nl80211Command::SetInterface).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::Iftype(Nl80211Iftype::Station),
                Nl80211Attr::Use4Addr(true),
            ]
        );

        let parsed_again = Nl80211IfaceParsed::from(&msg);
        assert_eq!(parsed_again.if_index, Some(7));
        assert_eq!(parsed_again.iftype, Some(Nl80211Iftype::Station));
    }

    #[test]
    fn build_new_interface_includes_mac_and_4addr() {
        let parsed = Nl80211IfaceParsed {
            wiphy: Some(3),
            if_name: Some("wlan1".to_string()),
            iftype: Some(Nl80211Iftype::Ap),
            mac: Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            use_4addr: Some(false),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::NewInterface).unwrap();
        assert!(msg.attributes.contains(&Nl80211Attr::Wiphy(3)));
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::IfName("wlan1".to_string()))
        );
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::Iftype(Nl80211Iftype::Ap))
        );
        assert!(
            msg.attributes.contains(&Nl80211Attr::Mac([
                0x02, 0x00, 0x00, 0x00, 0x01, 0x00
            ]))
        );
        assert!(msg.attributes.contains(&Nl80211Attr::Use4Addr(false)));
    }

    #[test]
    fn ifname_is_limited_to_ifnamsiz_and_rejects_nul() {
        let longest = Nl80211IfaceParsed {
            wiphy: Some(1),
            if_name: Some("a".repeat(15)),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        assert!(longest.build(Nl80211Command::NewInterface).is_ok());

        let too_long = Nl80211IfaceParsed {
            wiphy: Some(1),
            if_name: Some("a".repeat(16)),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        let err = too_long.build(Nl80211Command::NewInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let with_nul = Nl80211IfaceParsed {
            wiphy: Some(1),
            if_name: Some("wlan0\0wlan1".to_string()),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        let err = with_nul.build(Nl80211Command::NewInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn set_wiphy_builds_tx_power_attributes() {
        let parsed = Nl80211IfaceParsed {
            if_index: Some(7),
            tx_power_level: Some(2000),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::SetWiphy).unwrap();
        assert_eq!(msg.attributes.len(), 3);
        assert!(msg.attributes.contains(&Nl80211Attr::IfIndex(7)));
        assert!(msg.attributes.contains(&Nl80211Attr::WiphyTxPowerSetting(
            Nl80211TxPowerSetting::Fixed
        )));
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::WiphyTxPowerLevel(2000))
        );

        let automatic = Nl80211IfaceParsed {
            if_index: Some(7),
            tx_power_setting: Some(Nl80211TxPowerSetting::Automatic),
            tx_power_level: Some(2000),
            ..Default::default()
        };
        let msg = automatic.build(Nl80211Command::SetWiphy).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::WiphyTxPowerSetting(
                    Nl80211TxPowerSetting::Automatic
                ),
            ]
        );
    }

    #[test]
    fn set_wiphy_requires_level_for_non_automatic_setting() {
        let parsed = Nl80211IfaceParsed {
            if_index: Some(7),
            tx_power_setting: Some(Nl80211TxPowerSetting::Limited),
            ..Default::default()
        };
        let err = parsed.build(Nl80211Command::SetWiphy).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn wdev_is_used_when_ifindex_is_missing() {
        let parsed = Nl80211IfaceParsed {
            wdev: Some(0x17_0000_0001),
            iftype: Some(Nl80211Iftype::Ap),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::SetInterface).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::Iftype(Nl80211Iftype::Ap),
                Nl80211Attr::Wdev(0x17_0000_0001),
            ]
        );
    }

    #[test]
    fn get_interface_requires_ifindex_or_wdev() {
        let parsed = Nl80211IfaceParsed {
            if_name: Some("wlan0".to_string()),
            ..Default::default()
        };
        let err = parsed.build(Nl80211Command::GetInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}
