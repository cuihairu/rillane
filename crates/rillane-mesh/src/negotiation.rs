//! Managed capability negotiation (RIL-050): mesh capability exchange rides on managed channels
//! (only mTLS-authenticated NodeIds count as managed claims), and the data plane decides
//! from the negotiation result - unauthenticated claims are always rejected; missing
//! capabilities fall back conservatively and record the reason into the negotiation
//! result; never silently fail-open (contrast with the P1-4 mixed-deploy upgrade window's
//! "do not fill in when the peer version cannot be confirmed" - that is a sender-side
//! connectivity fallback, not the negotiation surface: the negotiation surface yields an
//! explicit verdict under managed claims).

use serde::{Deserialize, Serialize};

use crate::NodeId;

/// Stable reason code: capability claim not authenticated (unmanaged - always rejected)
pub const CODE_CAP_UNTRUSTED: &str = "mesh.cap.untrusted";
/// Stable reason code: no common frame version (incompatible - names both version sets)
pub const CODE_CAP_INCOMPATIBLE: &str = "mesh.cap.incompatible";

/// Capability offer (closed field set - the negotiator judges each field explicitly, no semantic guessing)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CapabilityOffer {
    /// Supported MeshEnvelope frame versions (declared in ascending order; P1-4: 1 = base frame, 2 = padded frame)
    pub envelope_versions: Vec<u32>,
    /// Frame padding capability (P1-4 version gate - explicitly off if either side lacks it)
    pub padding: bool,
    /// Whether full UDP mesh secure carriage is ready (not ready = UDP mesh explicitly refused,
    /// no cleartext bypass - same line as mesh.md "Security and Data Plane")
    pub udp_secure_carriage: bool,
}

/// Peer trust surface: managed = a claim over an mTLS-authenticated channel; everything else is unmanaged
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrust {
    /// Claim over an authenticated (identity-bound) managed channel
    Managed,
    /// Unauthenticated (cleartext channel / anonymous source) - claim is untrusted
    Untrusted,
}

/// Peer hello (capability claim + trust surface)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHello {
    pub peer: NodeId,
    pub offer: CapabilityOffer,
    pub trust: PeerTrust,
}

/// Negotiation error (stable reason code + named detail)
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NegotiationError {
    #[error("{CODE_CAP_UNTRUSTED}: peer capability claim not authenticated ({0}) - only managed-channel claims accepted")]
    Untrusted(NodeId),
    #[error("{CODE_CAP_INCOMPATIBLE}: no common frame version (local {local:?} / peer {peer:?})")]
    IncompatibleVersions {
        /// Versions declared by the local side
        local: Vec<u32>,
        /// Versions declared by the peer side
        peer: Vec<u32>,
    },
}

/// Negotiation result (data-plane decision input); conservative fallback always carries a reason (auditable, never silent)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    pub peer: NodeId,
    /// Data-plane frame version = highest common version in the intersection of both version sets
    pub envelope_version: u32,
    /// Frame padding = on only when both sides declare it; if either side lacks it, false + reason
    pub padding: bool,
    /// UDP mesh = allowed only when both sides have secure carriage ready; either side not ready means refused + reason
    pub udp_mesh_allowed: bool,
    /// Conservative fallback reasons (recorded explicitly into the decision, never a silent downgrade)
    pub notes: Vec<String>,
}

/// Managed negotiation: verify trust first, then find the version intersection, then judge each capability explicitly.
///
/// - **Trust first**: unmanaged claims are rejected outright (`mesh.cap.untrusted`) - the capability
///   surface does not accept anonymous offers; the mixed-deploy upgrade window connectivity fallback
///   (sender-side non-padding) is orthogonal: on the negotiation surface no claim means no capability,
///   and absence is never treated as possession;
/// - **Version intersection**: take the highest common version in the intersection of both
///   declared version sets (highest compatible tier under the ascending-order convention); no
///   intersection means `mesh.cap.incompatible` naming both version sets;
/// - **Explicit conservatism**: padding / UDP secure carriage are judged field by field, with the
///   missing side recorded in `notes` - fallbacks are auditable, never fail-open.
pub fn negotiate(
    local: &CapabilityOffer,
    hello: &PeerHello,
) -> Result<Negotiated, NegotiationError> {
    if hello.trust != PeerTrust::Managed {
        return Err(NegotiationError::Untrusted(hello.peer.clone()));
    }
    let mut common = local
        .envelope_versions
        .iter()
        .filter(|v| hello.offer.envelope_versions.contains(v))
        .copied()
        .collect::<Vec<_>>();
    common.sort_unstable();
    let Some(envelope_version) = common.pop() else {
        return Err(NegotiationError::IncompatibleVersions {
            local: local.envelope_versions.clone(),
            peer: hello.offer.envelope_versions.clone(),
        });
    };
    let mut notes = Vec::new();
    let padding = local.padding && hello.offer.padding;
    if local.padding && !hello.offer.padding {
        notes.push("padding: peer did not declare - explicitly off (no fail-open)".to_string());
    } else if !local.padding && hello.offer.padding {
        notes.push("padding: local did not declare - explicitly off".to_string());
    }
    let udp_mesh_allowed = local.udp_secure_carriage && hello.offer.udp_secure_carriage;
    if !udp_mesh_allowed {
        let side = match (local.udp_secure_carriage, hello.offer.udp_secure_carriage) {
            (true, false) => "peer",
            (false, true) | (false, false) => "local",
            (true, true) => "none",
        };
        notes.push(format!(
            "udp mesh: {side} secure carriage incomplete - explicitly refused (cannot bypass in cleartext)"
        ));
    }
    Ok(Negotiated {
        peer: hello.peer.clone(),
        envelope_version,
        padding,
        udp_mesh_allowed,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(versions: &[u32], padding: bool, udp: bool) -> CapabilityOffer {
        CapabilityOffer {
            envelope_versions: versions.to_vec(),
            padding,
            udp_secure_carriage: udp,
        }
    }

    fn hello(versions: &[u32], padding: bool, udp: bool, trust: PeerTrust) -> PeerHello {
        PeerHello {
            peer: "peer-1".to_string(),
            offer: offer(versions, padding, udp),
            trust,
        }
    }

    /// Version intersection takes the highest common version (converges even when the declared sets differ)
    #[test]
    fn common_version_takes_max_of_intersection() {
        let local = offer(&[1, 2], true, true);
        let out = negotiate(&local, &hello(&[2, 3], true, true, PeerTrust::Managed))
            .expect("intersection should succeed");
        assert_eq!(out.envelope_version, 2, "highest common version");
        assert_eq!(out.peer, "peer-1");
        assert!(out.padding && out.udp_mesh_allowed);
        assert!(
            out.notes.is_empty(),
            "no fallback notes when complete: {:?}",
            out.notes
        );
    }

    /// Unmanaged claims are always rejected - capability surface does not accept anonymous offers (stable reason code)
    #[test]
    fn untrusted_hello_is_rejected_with_stable_code() {
        let local = offer(&[1, 2], true, true);
        let err = negotiate(&local, &hello(&[1, 2], true, true, PeerTrust::Untrusted))
            .expect_err("unmanaged must be rejected");
        assert!(
            err.to_string().contains(CODE_CAP_UNTRUSTED),
            "actual: {err}"
        );
        assert!(err.to_string().contains("peer-1"), "names the peer: {err}");
    }

    /// No common version: names both version sets (stable reason code, no semantic guessing)
    #[test]
    fn no_common_version_names_both_sets() {
        let local = offer(&[1], true, true);
        let err = negotiate(&local, &hello(&[3, 4], true, true, PeerTrust::Managed))
            .expect_err("no intersection must be rejected");
        let NegotiationError::IncompatibleVersions { local, peer } = &err else {
            panic!("should be IncompatibleVersions: {err:?}");
        };
        assert_eq!(local, &[1]);
        assert_eq!(peer, &[3, 4]);
        assert!(err.to_string().contains(CODE_CAP_INCOMPATIBLE));
    }

    /// One-sided missing padding: explicitly off + auditable reason (both directions checked - never silent)
    #[test]
    fn one_sided_padding_conserves_with_note() {
        let local = offer(&[1, 2], true, true);
        let out = negotiate(&local, &hello(&[2], false, true, PeerTrust::Managed))
            .expect("negotiation should succeed");
        assert!(!out.padding, "one-sided absence means off");
        assert_eq!(
            out.notes.len(),
            1,
            "fallback must carry a reason: {:?}",
            out.notes
        );
        assert!(
            out.notes[0].contains("peer did not declare"),
            "names the missing side"
        );

        let local = offer(&[1, 2], false, true);
        let out = negotiate(&local, &hello(&[2], true, true, PeerTrust::Managed))
            .expect("negotiation should succeed");
        assert!(!out.padding);
        assert!(
            out.notes[0].contains("local did not declare"),
            "both directions named: {:?}",
            out.notes
        );
    }

    /// UDP secure carriage incomplete: either side not ready means explicit refusal + reason (no cleartext bypass)
    #[test]
    fn incomplete_udp_carriage_is_refused_explicitly() {
        let local = offer(&[1, 2], true, true);
        let out = negotiate(&local, &hello(&[2], true, false, PeerTrust::Managed))
            .expect("negotiation should succeed");
        assert!(!out.udp_mesh_allowed, "peer not ready means refused");
        assert!(
            out.notes[0].contains("peer") && out.notes[0].contains("cleartext"),
            "{:?}",
            out.notes
        );

        let local = offer(&[1, 2], true, false);
        let out = negotiate(&local, &hello(&[2], true, true, PeerTrust::Managed))
            .expect("negotiation should succeed");
        assert!(!out.udp_mesh_allowed, "local not ready also means refused");
        assert!(out.notes[0].contains("local"), "{:?}", out.notes);

        // Only allowed with both sides ready and no notes
        let local = offer(&[1, 2], true, true);
        let out =
            negotiate(&local, &hello(&[2], true, true, PeerTrust::Managed)).expect("complete");
        assert!(out.udp_mesh_allowed);
        assert!(out.notes.is_empty());
    }
}
