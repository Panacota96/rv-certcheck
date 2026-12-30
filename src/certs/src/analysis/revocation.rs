//! OWNER: A. CRL and OCSP evaluation (offline; `--online` fetching lives in `online.rs`, audited by core).
//!
//! Rules, so the report can state exactly why a status was given:
//! - Only complete CRLs establish non-revocation. A direct, authenticated listing can establish
//!   revocation even in a partition or delta. The issuer's keyUsage must allow cRLSign.
//! - An OCSP response covers it when it is `successful`, OpenSSL's `OCSP_basic_verify` accepts its signature
//!   (by the issuer itself or a responder the issuer delegated with id-kp-OCSPSigning; the responder's
//!   certificate is judged at producedAt) and it holds a SingleResponse for the certificate's CertID (SHA-1 or
//!   SHA-256).
//! - Check scope and dates before using any entry. Every matching entry counts.
//! - A confirmed revocation at the date checked takes precedence. An unusable listing or contradictory
//!   statuses preclude Good. Report later revocations in the note, giving priority to possible compromise.
//! - Nothing usable → `Unknown`, with every reason.
use super::parse::{cert_info, crl_info, ocsp_info_matching};
use super::util::*;
use crate::model::*;
use openssl::hash::MessageDigest;
use openssl::ocsp::{OcspCertId, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509, X509Crl};

pub fn check_revocation(
    cert_der: &[u8],
    issuer_der: &[u8],
    crls: &[LabeledDer],
    ocsp: &[LabeledDer],
    at: &str,
) -> CertResult<RevocationStatus> {
    Ok(check_detailed(cert_der, issuer_der, crls, ocsp, at)?.status)
}

/// The status plus a human note when it needs one (revoked after the date; information issued after it).
#[derive(Clone, Debug)]
pub(crate) struct RevResult {
    pub status: RevocationStatus,
    pub note: Option<String>,
    /// The issuer's listing rules out earlier tokens, even if the status is `Unknown`.
    pub compromise: bool,
    /// Some evidence names the certificate as revoked, although the status is not `Revoked`.
    pub listed: bool,
}

enum Outcome {
    /// Evidence that keeps the status from being `Good`, and whether it names the certificate.
    Doubt { listed: bool, compromise: bool },
    Revoked {
        reason: String,
        revoked_at: String,
        source: RevocationSource,
    },
    Good {
        priority: Priority,
        compromise: bool,
        source: RevocationSource,
        note: Option<String>,
    },
}

const LISTED: &str = "lists this serial as revoked";

/// Only these stated reasons preserve earlier tokens (RFC 3161 section 4).
fn keeps_earlier_tokens_valid(reason: &str, stated: bool) -> bool {
    stated
        && matches!(
            reason,
            "unspecified" | "affiliationChanged" | "superseded" | "cessationOfOperation"
        )
}

fn reason_text(reason: &str, stated: bool) -> &str {
    if stated { reason } else { "no readable reason" }
}

const DOUBT: Outcome = Outcome::Doubt {
    listed: false,
    compromise: false,
};

fn x509(der: &[u8], what: &str) -> CertResult<X509> {
    X509::from_der(der)
        .or_else(|_| X509::from_pem(der))
        .map_err(|e| parse_err(what, e))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Unlisted,
    Later,
    LaterCompromise,
}

struct CheckTime<'a> {
    at: &'a str,
    epoch: i64,
    not_after: i64,
    now: i64,
}

/// How long an answer without nextUpdate is used, in seconds.
const NO_NEXT_UPDATE_AGE: i64 = 86_400;

/// An error rules out the list. A restriction rules out inferring Good from it.
fn covers(crl_der: &[u8], cert: &CertInfo) -> Result<Option<&'static str>, &'static str> {
    use der::Decode;
    use x509_cert::ext::pkix::{
        CrlDistributionPoints,
        crl::IssuingDistributionPoint,
        name::{DistributionPointName, GeneralName},
    };
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS;
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(crl_der)
        .map_err(|_| "it could not be read")?;
    let mut restriction = None;
    let mut point = None;
    for ext in crl.extensions() {
        match ext.oid.to_id_string().as_str() {
            "2.5.29.27" => {
                x509_cert::ext::pkix::BaseCrlNumber::from_der(ext.value)
                    .map_err(|_| "the delta CRL indicator could not be read")?;
                restriction = Some("it is a delta CRL");
            }
            "2.5.29.28" => {
                let p = IssuingDistributionPoint::from_der(ext.value)
                    .map_err(|_| "its issuing distribution point could not be read")?;
                let ca = cert.basic_constraints.as_ref().is_some_and(|b| b.ca);
                if p.indirect_crl {
                    return Err("it is an indirect CRL");
                }
                if p.only_contains_attribute_certs
                    || (p.only_contains_user_certs && ca)
                    || (p.only_contains_ca_certs && !ca)
                {
                    return Err("it does not cover this type of certificate");
                }
                if p.only_some_reasons.is_some() {
                    restriction = Some("it covers only some reasons");
                }
                if point.replace(p).is_some() {
                    return Err("it has repeated issuing distribution points");
                }
            }
            _ if matches!(
                ext.parsed_extension(),
                ParsedExtension::AuthorityKeyIdentifier(_) | ParsedExtension::CRLNumber(_)
            ) => {}
            _ if ext.critical => return Err("it has a critical extension that is not understood"),
            _ => {}
        }
    }
    // An entry can change the issuer of subsequent entries, even across a partition.
    for entry in crl.iter_revoked_certificates() {
        for ext in entry.extensions() {
            if ext.oid.to_id_string() == "2.5.29.29" {
                return Err("an entry has certificateIssuer");
            }
            if ext.oid.to_id_string() == "2.5.29.21" {
                if !matches!(ext.parsed_extension(), ParsedExtension::ReasonCode(code) if matches!(code.0, 0..=6 | 8..=10))
                {
                    return Err("an entry has an unreadable or unknown reason");
                }
            } else if ext.critical {
                return Err("an entry has a critical extension that is not understood");
            }
        }
    }
    // The public URI list has lost the per-point restrictions. Never union reason masks.
    let (_, certificate) = X509Certificate::from_der(&cert.der)
        .map_err(|_| "the certificate distribution points could not be read")?;
    let named = point.and_then(|p| p.distribution_point);
    if let Some(ext) = certificate
        .get_extension_unique(&OID_X509_EXT_CRL_DISTRIBUTION_POINTS)
        .map_err(|_| "the certificate has repeated CRL distribution point extensions")?
    {
        let points = CrlDistributionPoints::from_der(ext.value)
            .map_err(|_| "the certificate distribution points could not be read")?;
        let mut limited = false;
        let complete = points.0.iter().any(|dp| {
            let matches = match (&named, &dp.distribution_point) {
                (None, Some(_)) => true,
                (
                    Some(DistributionPointName::FullName(names)),
                    Some(DistributionPointName::FullName(other)),
                ) => names.iter().any(|n| {
                    matches!(
                        n,
                        GeneralName::UniformResourceIdentifier(_) | GeneralName::DirectoryName(_)
                    ) && other.contains(n)
                }),
                _ => false,
            };
            limited |= matches || named.is_none();
            matches && dp.reasons.is_none() && dp.crl_issuer.is_none()
        });
        if !complete {
            restriction = Some(if limited {
                "no matching certificate distribution point covers all reasons without cRLIssuer"
            } else {
                "its distribution point is not one the certificate names"
            });
        }
    } else if named.is_some() {
        restriction = Some("its distribution point is not one the certificate names");
    }
    Ok(restriction)
}

enum Evidence {
    Crl { restriction: Option<&'static str> },
    Ocsp { produced: i64 },
}

/// Judges one answer at `at`. A listing gives the reason, date and whether the reason was stated.
fn judge(
    source: RevocationSource,
    revoked: Option<(String, String, bool)>,
    time: &CheckTime,
    evidence: Evidence,
    reasons: &mut Vec<String>,
) -> CertResult<Option<Outcome>> {
    let (what, restriction, produced) = match evidence {
        Evidence::Crl { restriction } => ("CRL", restriction, None),
        Evidence::Ocsp { produced } => ("OCSP response", None, Some(produced)),
    };
    let this_e = source
        .this_update
        .as_deref()
        .map(rfc3339_to_epoch)
        .transpose()?;
    let next_e = source
        .next_update
        .as_deref()
        .map(rfc3339_to_epoch)
        .transpose()?;
    let at = time.at;
    let at_e = time.epoch;
    let revoked_e = revoked
        .as_ref()
        .map(|(_, date, _)| rfc3339_to_epoch(date))
        .transpose()?;
    // Allow five minutes for clock differences.
    let invalid = if this_e.is_none_or(|t| t > time.now + 300) {
        Some("is dated in the future")
    } else if next_e.zip(this_e).is_some_and(|(next, this)| next < this) {
        Some("has nextUpdate before thisUpdate")
    } else if produced.zip(this_e).is_some_and(|(p, t)| p + 300 < t) {
        Some("has producedAt before thisUpdate")
    } else if revoked_e.zip(this_e).is_some_and(|(r, t)| r > t) {
        Some("has a revocation date after thisUpdate")
    } else {
        None
    };
    let stale = next_e.is_none() && this_e.is_some_and(|t| at_e - t > NO_NEXT_UPDATE_AGE);
    let expired = this_e
        .into_iter()
        .chain(produced)
        .any(|t| t > time.not_after);
    let listed = revoked
        .as_ref()
        .is_some_and(|(reason, ..)| reason != "removeFromCRL");
    // Kept whatever else makes the evidence unusable, so that no other file can hide it.
    let rejects_earlier_tokens = invalid.is_none()
        && revoked_e.is_some_and(|r| r > at_e)
        && revoked
            .as_ref()
            .is_some_and(|(reason, _, stated)| !keeps_earlier_tokens_valid(reason, *stated));
    // A permanent listing survives age, expiry and partial scope. None of them can prove Good.
    if invalid.is_none()
        && listed
        && revoked_e.is_some_and(|r| r <= at_e)
        && let Some((reason, revoked_at, _)) = revoked.as_ref()
        && (!(expired || stale) || reason != "certificateHold")
    {
        return Ok(Some(Outcome::Revoked {
            reason: reason.clone(),
            revoked_at: revoked_at.clone(),
            source,
        }));
    }
    let unusable = if let Some(why) = invalid {
        Some(why.into())
    } else if stale {
        Some(format!(
            "has no nextUpdate and was issued more than a day before the date checked ({at})"
        ))
    } else if expired {
        Some("was issued after the certificate expired".into())
    } else if revoked.is_some() && !listed {
        Some("contains removeFromCRL, which does not establish status".into())
    } else {
        restriction.map(str::to_owned)
    };
    if let Some(why) = unusable {
        reasons.push(format!("{what} {} {why}", source.origin));
        if let Some((reason, date, stated)) = revoked.as_ref().filter(|_| listed) {
            let reason = reason_text(reason, *stated);
            reasons.push(format!(
                "{what} {} {LISTED} on {date} ({reason})",
                source.origin
            ));
        }
        return Ok(listed.then_some(Outcome::Doubt {
            listed: true,
            compromise: rejects_earlier_tokens,
        }));
    }
    if let Some((reason, revoked_at, stated)) = &revoked {
        // Keep the report's source and note order independent of the token rule.
        let priority = if !*stated
            || matches!(
                reason.as_str(),
                "keyCompromise" | "cACompromise" | "aACompromise"
            ) {
            Priority::LaterCompromise
        } else {
            Priority::Later
        };
        let reason = reason_text(reason, *stated);
        let note = format!(
            "{what} {} lists the certificate as revoked on {revoked_at} ({reason}), after the date checked ({at}): it was not revoked at that date",
            source.origin
        );
        return Ok(Some(Outcome::Good {
            priority,
            compromise: rejects_earlier_tokens,
            source,
            note: Some(note),
        }));
    }
    let issued_after = this_e.is_some_and(|t| t > at_e);
    if !issued_after && next_e.is_some_and(|n| n < at_e) {
        reasons.push(format!(
            "{what} {} expired at the validation time (nextUpdate {} is before {at})",
            source.origin,
            source.next_update.as_deref().unwrap_or("?")
        ));
        return Ok(None);
    }
    let note = issued_after.then(|| {
        format!(
            "{what} {} was issued on {}, after the date checked ({at}), and lists no revocation of this certificate",
            source.origin,
            source.this_update.as_deref().unwrap_or("?")
        )
    });
    Ok(Some(Outcome::Good {
        source,
        note,
        priority: Priority::Unlisted,
        compromise: false,
    }))
}

pub(crate) fn check_detailed(
    cert_der: &[u8],
    issuer_der: &[u8],
    crls: &[LabeledDer],
    ocsp: &[LabeledDer],
    at: &str,
) -> CertResult<RevResult> {
    let at_e = rfc3339_to_epoch(at)?;
    let cert = x509(cert_der, "certificate")?;
    let issuer = x509(issuer_der, "issuer certificate")?;
    let issuer_info = cert_info(&issuer.to_der().map_err(|e| parse_err("issuer", e))?)?;
    let issuer_key = issuer
        .public_key()
        .map_err(|e| crypto_err("issuer public key", e))?;
    let cert_i = cert_info(&cert.to_der().map_err(|e| parse_err("certificate", e))?)?;
    let time = CheckTime {
        at,
        epoch: at_e,
        not_after: rfc3339_to_epoch(&cert_i.not_after)?,
        now: crate::utc::UtcTime::now().unix(),
    };
    let serial = &cert_i.serial_hex;
    let mut reasons: Vec<String> = vec![];
    let mut outcomes: Vec<Outcome> = vec![];

    // CRL serial comparisons require a non-negative certificate serial.
    let crls = if !crls.is_empty() && serial.starts_with('-') {
        reasons.push("the certificate has a negative serial number: CRLs were not used".into());
        &[]
    } else {
        crls
    };
    for l in crls {
        let crl = match X509Crl::from_der(&l.der).or_else(|_| X509Crl::from_pem(&l.der)) {
            Ok(c) => c,
            Err(_) => {
                reasons.push(format!("CRL {} could not be read", l.origin));
                continue;
            }
        };
        if crl.issuer_name().try_cmp(cert.issuer_name()).ok() != Some(std::cmp::Ordering::Equal) {
            continue; // another CA's CRL: does not cover this certificate
        }
        let info = match crl_info(&crl.to_der().map_err(|e| parse_err("CRL", e))?) {
            Ok(info) => info,
            Err(e) => {
                reasons.push(format!("CRL {}: {}", l.origin, e.message));
                outcomes.push(DOUBT);
                continue;
            }
        };
        let mut entries = info
            .revoked
            .into_iter()
            .filter(|r| &r.serial_hex == serial)
            .peekable();
        let coverage = if issuer.subject_name().try_cmp(cert.issuer_name()).ok()
            != Some(std::cmp::Ordering::Equal)
            || !cert.verify(&issuer_key).unwrap_or(false)
        {
            Err("the supplied issuer did not issue this certificate")
        } else if !crl.verify(&issuer_key).unwrap_or(false) {
            Err("its signature does not verify with the issuer's public key")
        } else if !issuer_info.key_usage.is_empty()
            && !issuer_info.key_usage.iter().any(|k| k == "cRLSign")
        {
            Err("the issuer's key usage does not include cRLSign")
        } else {
            covers(&info.der, &cert_i)
        };
        let restriction = match coverage {
            Ok(restriction) => restriction,
            Err(why) => {
                reasons.push(format!("CRL {}: {why}", l.origin));
                // An unusable list signed by the issuer can still rule out a token.
                let genuine = crl.verify(&issuer_key).unwrap_or(false);
                let mut seen = std::collections::HashSet::new();
                for r in entries.filter(|r| r.reason != "removeFromCRL") {
                    if seen.insert((r.reason.clone(), r.revoked_at.clone(), r.reason_stated)) {
                        reasons.push(format!(
                            "CRL {} {LISTED} on {} ({})",
                            l.origin,
                            r.revoked_at,
                            reason_text(&r.reason, r.reason_stated)
                        ));
                    }
                    outcomes.push(Outcome::Doubt {
                        listed: true,
                        compromise: genuine
                            && !r.foreign_issuer
                            && !keeps_earlier_tokens_valid(&r.reason, r.reason_stated),
                    });
                }
                continue;
            }
        };
        let source = RevocationSource {
            kind: RevocationSourceKind::Crl,
            origin: l.origin.clone(),
            sha256: l.sha256.clone(),
            this_update: Some(info.this_update),
            next_update: info.next_update,
        };
        if entries.peek().is_none() {
            outcomes.extend(judge(
                source,
                None,
                &time,
                Evidence::Crl { restriction },
                &mut reasons,
            )?);
        } else {
            // A serial listed again with the same facts adds nothing but text.
            let mut seen = std::collections::HashSet::new();
            for entry in entries {
                let revoked = (entry.reason, entry.revoked_at, entry.reason_stated);
                if !seen.insert(revoked.clone()) {
                    continue;
                }
                outcomes.extend(judge(
                    source.clone(),
                    Some(revoked),
                    &time,
                    Evidence::Crl { restriction },
                    &mut reasons,
                )?);
            }
        }
    }

    for l in ocsp {
        match ocsp_one(l, &cert, &issuer, serial, &time, &mut reasons) {
            Ok(answers) => outcomes.extend(answers),
            Err(e) => {
                reasons.push(format!("OCSP {}: {}", l.origin, e.message));
                outcomes.push(DOUBT);
            }
        }
    }

    // A confirmed revocation at the date checked takes precedence.
    if let Some(pos) = outcomes
        .iter()
        .position(|o| matches!(o, Outcome::Revoked { .. }))
        && let Outcome::Revoked {
            reason,
            revoked_at,
            source,
        } = outcomes.swap_remove(pos)
    {
        return Ok(RevResult {
            status: RevocationStatus::Revoked {
                reason,
                revoked_at,
                source,
            },
            note: None,
            compromise: false,
            listed: true,
        });
    }
    let listed = outcomes.iter().any(|o| {
        matches!(
            o,
            Outcome::Doubt { listed: true, .. }
                | Outcome::Good {
                    priority: Priority::Later | Priority::LaterCompromise,
                    ..
                }
        )
    });
    let compromise = outcomes.iter().any(|o| {
        matches!(
            o,
            Outcome::Doubt {
                compromise: true,
                ..
            } | Outcome::Good {
                compromise: true,
                ..
            }
        )
    });
    let mut notes = vec![];
    let mut good = None;
    let mut best = Priority::Unlisted;
    let doubt = outcomes.iter().any(|o| matches!(o, Outcome::Doubt { .. }));
    for o in outcomes {
        if let Outcome::Good {
            source,
            note,
            priority,
            ..
        } = o
        {
            if priority > best {
                best = priority;
                good = Some(source);
                notes.splice(0..0, note);
            } else {
                notes.extend(note);
                good.get_or_insert(source);
            }
        }
    }
    if let Some(source) = good.filter(|_| !doubt) {
        return Ok(RevResult {
            status: RevocationStatus::Good { source },
            note: (!notes.is_empty()).then(|| notes.join("; ")),
            compromise,
            listed,
        });
    }
    let source = if reasons.is_empty() {
        if crls.is_empty() && ocsp.is_empty() {
            "no CRL or OCSP response supplied".to_string()
        } else {
            format!(
                "none of the {} CRL(s) and {} OCSP response(s) supplied covers this certificate (issuer {})",
                crls.len(),
                ocsp.len(),
                name_string(cert.issuer_name())
            )
        }
    } else {
        // A later revocation must not vanish behind the evidence that caused the doubt.
        notes.extend(reasons);
        notes.join("; ")
    };
    Ok(RevResult {
        status: RevocationStatus::Unknown { source },
        note: None,
        compromise,
        listed,
    })
}

fn ocsp_one(
    l: &LabeledDer,
    cert: &X509,
    issuer: &X509,
    serial: &str,
    time: &CheckTime,
    reasons: &mut Vec<String>,
) -> CertResult<Vec<Outcome>> {
    let Ok(resp) = OcspResponse::from_der(&l.der) else {
        reasons.push(format!("OCSP {}: not an OCSP response", l.origin));
        return Ok(vec![]);
    };
    if resp.status() != OcspResponseStatus::SUCCESSFUL {
        reasons.push(format!(
            "OCSP {}: response status {}",
            l.origin,
            super::parse::ocsp_status_name(resp.status().as_raw())
        ));
        return Ok(vec![]);
    }
    let basic = resp
        .basic()
        .map_err(|e| parse_err("OCSP basic response", e))?;
    // OpenSSL computes both CertIDs. Decode them to match every SingleResponse, including repeats.
    use der::Decode;
    let mut request = OcspRequest::new().map_err(|e| crypto_err("OCSP request", e))?;
    for md in [
        MessageDigest::sha1(),
        MessageDigest::sha256(),
        MessageDigest::sha384(),
        MessageDigest::sha512(),
    ] {
        let id =
            OcspCertId::from_cert(md, cert, issuer).map_err(|e| crypto_err("OCSP CertID", e))?;
        request
            .add_id(id)
            .map_err(|e| crypto_err("OCSP CertID", e))?;
    }
    let ids = x509_ocsp::OcspRequest::from_der(
        &request
            .to_der()
            .map_err(|e| crypto_err("OCSP request", e))?,
    )
    .map_err(|e| parse_err("OCSP request", e))?
    .tbs_request
    .request_list;
    let info = ocsp_info_matching(&l.der, |id| {
        ids.iter().any(|req| {
            let expected = &req.req_cert;
            id.hash_algorithm.oid == expected.hash_algorithm.oid
                && id.issuer_name_hash == expected.issuer_name_hash
                && id.issuer_key_hash == expected.issuer_key_hash
                && id.serial_number == expected.serial_number
        })
    })?;
    let produced = info
        .produced_at
        .as_deref()
        .ok_or_else(|| parse_err("OCSP", "the signed response data could not be decoded"))?;
    let produced = rfc3339_to_epoch(produced)?;
    if info.responses.is_empty() {
        reasons.push(format!(
            "OCSP {}: no answer for serial {} of this issuer",
            l.origin, serial
        ));
        return Ok(vec![]);
    }
    // Signature: the issuer itself or a delegated responder, the responder's certificate judged at producedAt.
    let mut sb = X509StoreBuilder::new().map_err(|e| crypto_err("store", e))?;
    sb.add_cert(issuer.clone())
        .map_err(|e| crypto_err("store", e))?;
    let mut param = X509VerifyParam::new().map_err(|e| crypto_err("store", e))?;
    param
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN)
        .map_err(|e| crypto_err("store", e))?;
    param.set_time(produced as _);
    sb.set_param(&param).map_err(|e| crypto_err("store", e))?;
    let store = sb.build();
    let mut certs = Stack::new().map_err(|e| crypto_err("stack", e))?;
    certs
        .push(issuer.clone())
        .map_err(|e| crypto_err("stack", e))?;
    let listed = info.responses.iter().any(|r| r.status == "revoked");
    let unusable = if basic.verify(&certs, &store, OcspFlag::empty()).is_err() {
        Some("its signature does not verify with the issuer or a responder it delegated")
    } else if produced > time.now + 300 {
        Some("producedAt is in the future")
    } else {
        None
    };
    let mut answers = vec![];
    if let Some(why) = unusable {
        reasons.push(format!("OCSP {}: {why}", l.origin));
        if listed {
            reasons.push(format!("OCSP {} {LISTED}", l.origin));
            answers.push(Outcome::Doubt {
                listed: true,
                compromise: false,
            });
        }
        return Ok(answers);
    }
    if info
        .responses
        .iter()
        .any(|r| r.status != info.responses[0].status)
    {
        reasons.push(format!("OCSP {}: contradictory answers", l.origin));
        answers.push(DOUBT);
    }
    for r in info.responses {
        if r.status == "unknown" {
            reasons.push(format!("OCSP {}: the responder said unknown", l.origin));
            continue;
        }
        let source = RevocationSource {
            kind: RevocationSourceKind::Ocsp,
            origin: l.origin.clone(),
            sha256: l.sha256.clone(),
            this_update: Some(r.this_update),
            next_update: r.next_update,
        };
        answers.extend(judge(
            source,
            r.reason
                .zip(r.revoked_at)
                .map(|(reason, date)| (reason, date, r.reason_stated)),
            time,
            Evidence::Ocsp { produced },
            reasons,
        )?);
    }
    Ok(answers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create::{
        build,
        derw::*,
        keys,
        signer::{SigAlg, Signer},
    };
    use crate::utc::UtcTime;
    use RevocationStatus::{Good, Revoked, Unknown};
    use openssl::pkey::PKey;
    use std::slice::from_ref;

    const ALG: SigAlg = SigAlg::Ed25519;
    const AT: &str = "2024-01-02T00:00:00Z";

    fn issuer() -> (Signer, Vec<u8>, Vec<u8>, UtcTime) {
        let key = Signer::Soft(PKey::generate_ed25519().unwrap());
        let name = name(&[("CN".into(), "Test CA".into())]).unwrap();
        let at = UtcTime::parse_rfc3339(AT).unwrap();
        let template = build::CertTemplate {
            serial: vec![3],
            issuer: name.clone(),
            subject: name.clone(),
            not_before: at.plus_days(-5),
            not_after: at.plus_days(5),
            spki: key.spki().unwrap(),
            extensions: vec![
                build::ext_basic_constraints(true, None),
                build::ext_cdp("http://example.test/a"),
            ],
        };
        let cert = build::certificate(&template, ALG, &key).unwrap();
        (key, name, cert, at)
    }

    fn both_orders(mut inputs: [LabeledDer; 2], check: impl Fn(&[LabeledDer])) {
        check(&inputs);
        inputs.reverse();
        check(&inputs);
    }

    fn point(uri: &[u8]) -> Vec<u8> {
        explicit(0, &implicit_cons(0, &implicit_prim(6, uri)))
    }

    fn idp(field: Vec<u8>) -> Vec<u8> {
        extension("2.5.29.28", true, &seq(&[field]))
    }

    fn crl(
        key: &Signer,
        issuer: &[u8],
        date: UtcTime,
        entries: &[Vec<u8>],
        extensions: &[Vec<u8>],
    ) -> LabeledDer {
        let mut fields = vec![int(1), ALG.alg_id(), issuer.to_vec(), time(date)];
        if !entries.is_empty() {
            fields.push(seq(entries));
        }
        if !extensions.is_empty() {
            fields.push(explicit(0, &seq(extensions)));
        }
        LabeledDer::new("crl", build::signed(seq(&fields), ALG, key).unwrap())
    }

    #[test]
    fn silence_requires_one_unrestricted_certificate_point() {
        let (key, name, issuer, at) = issuer();
        let a = point(b"http://example.test/a");
        let b = point(b"http://example.test/b");
        let list = |dp| crl(&key, &name, at, &[], &[idp(dp)]);
        let full = crl(&key, &name, at, &[], &[]);
        for limit in [
            implicit_prim(1, &[6, 0x40]),
            implicit_cons(2, &explicit(4, &name)),
        ] {
            for unrestricted in [false, true] {
                let mut points = [
                    seq(&[a.clone(), limit.clone()]),
                    if unrestricted {
                        seq(from_ref(&b))
                    } else {
                        seq(&[b.clone(), implicit_prim(1, &[5, 0x20])])
                    },
                ];
                for _ in 0..2 {
                    let cert = build::certificate(
                        &build::CertTemplate {
                            serial: vec![3],
                            issuer: name.clone(),
                            subject: name.clone(),
                            not_before: at.plus_days(-5),
                            not_after: at.plus_days(5),
                            spki: key.spki().unwrap(),
                            extensions: vec![extension("2.5.29.31", false, &seq(&points))],
                        },
                        ALG,
                        &key,
                    )
                    .unwrap();
                    let urls = cert_info(&cert).unwrap().crl_dps;
                    assert_eq!(urls.len(), 2);
                    assert!(urls.contains(&"http://example.test/a".to_string()));
                    let check = |lists: &[LabeledDer]| {
                        check_revocation(&cert, &issuer, lists, &[], AT).unwrap()
                    };
                    assert!(
                        matches!(check(&[list(a.clone())]), Unknown { source } if source.contains("reasons") && source.contains("cRLIssuer"))
                    );
                    assert_eq!(matches!(check(from_ref(&full)), Good { .. }), unrestricted);
                    both_orders([list(a.clone()), list(b.clone())], |lists| {
                        assert_eq!(matches!(check(lists), Good { .. }), unrestricted);
                    });
                    points.reverse();
                }
            }
        }
    }

    #[test]
    fn crls_require_full_coverage_and_current_dates() {
        let (key, name, cert, at) = issuer();
        let list = |date, entries: &[Vec<u8>], extensions: &[Vec<u8>]| {
            crl(&key, &name, date, entries, extensions)
        };
        let check = |lists: &[LabeledDer]| check_revocation(&cert, &cert, lists, &[], AT).unwrap();
        let good = list(at.plus_days(-1), &[], &[]);
        let listed = seq(&[int(3), time(at)]);
        let later = seq(&[int(3), time(at.plus_days(1))]);
        let with_ext = |ext| seq(&[int(3), time(at), seq(&[ext])]);
        let remove = with_ext(extension("2.5.29.21", false, &enumerated(8)));
        let hold = with_ext(extension("2.5.29.21", false, &enumerated(6)));
        let unknown = extension("1.2.3.4", true, &null());
        let delta = extension("2.5.29.27", true, &int(1));
        let doubtful = |bad| {
            both_orders([good.clone(), bad], |lists| {
                assert!(matches!(check(lists), Unknown { .. }))
            })
        };
        let confirmed = |rev| {
            both_orders([good.clone(), rev], |lists| {
                assert!(matches!(check(lists), Revoked { .. }))
            })
        };
        for ext in [
            delta.clone(),
            idp(point(b"http://example.test/b")),
            idp(implicit_prim(3, &[6, 0x40])),
        ] {
            assert!(matches!(
                check(&[list(at, &[], from_ref(&ext))]),
                Unknown { .. }
            ));
            assert!(matches!(
                check(&[list(at, from_ref(&remove), from_ref(&ext))]),
                Unknown { .. }
            ));
            confirmed(list(at, from_ref(&listed), from_ref(&ext)));
            doubtful(list(at.plus_days(1), from_ref(&later), &[ext]));
        }
        // A list that cannot be used and does not name the certificate leaves other evidence intact.
        let mut unsigned = list(at, &[], &[]);
        *unsigned.der.last_mut().unwrap() ^= 1;
        for unrelated in [
            unsigned,
            list(at, &[], from_ref(&unknown)),
            list(at, &[], &[idp(implicit_prim(1, &[255]))]),
            list(UtcTime::now().plus_days(1), &[], &[]),
        ] {
            both_orders([good.clone(), unrelated], |lists| {
                assert!(matches!(check(lists), Good { .. }))
            });
        }
        let other = seq(&[int(4), time(at), seq(from_ref(&unknown))]);
        assert!(matches!(check(&[list(at, &[other], &[])]), Unknown { .. }));
        for ext in [
            unknown.clone(),
            idp(implicit_prim(4, &[255])),
            idp(implicit_prim(1, &[255])),
        ] {
            for extensions in [vec![ext.clone(), delta.clone()], vec![delta.clone(), ext]] {
                doubtful(list(at, from_ref(&listed), &extensions));
            }
        }
        for ext in [
            unknown,
            extension("2.5.29.29", false, &seq(&[explicit(4, &name)])),
        ] {
            doubtful(list(at, &[with_ext(ext)], from_ref(&delta)));
        }
        assert!(matches!(
            check(&[list(at, &[], &[idp(point(b"http://example.test/a"))])]),
            Good { .. }
        ));
        assert!(matches!(check(from_ref(&good)), Good { .. }));
        for date in [
            UtcTime::from_unix(at.unix() - 86_401).unwrap(),
            UtcTime::now().plus_days(1),
        ] {
            assert!(matches!(check(&[list(date, &[], &[])]), Unknown { .. }));
        }
        let old = UtcTime::from_unix(at.unix() - 86_401).unwrap();
        let early = |date: UtcTime, code| {
            let reason = extension("2.5.29.21", false, &enumerated(code));
            list(
                date,
                &[seq(&[int(3), time(at.plus_days(-2)), seq(&[reason])])],
                &[],
            )
        };
        confirmed(early(old, 1));
        doubtful(early(old, 6));
        doubtful(early(UtcTime::now().plus_days(1), 1));
        // Not one of these lists can show that the certificate is good.
        let reason = extension("2.5.29.21", false, &enumerated(7));
        let twice = idp(point(b"http://example.test/a"));
        for bad in [
            list(at, from_ref(&remove), &[]),
            list(at, &[seq(&[int(4), time(at), seq(&[reason])])], &[]),
            list(at, &[], &[idp(implicit_prim(1, &[255])), delta.clone()]),
            list(at, &[], &[idp(implicit_prim(5, &[255]))]),
            list(at, &[], &[twice.clone(), twice]),
        ] {
            assert!(matches!(check(&[bad]), Unknown { .. }));
        }
        let backwards = build::crl(&name, &[1; 20], at, at.plus_days(-1), 1, &[], ALG, &key);
        let backwards = LabeledDer::new("crl", backwards.unwrap());
        assert!(
            matches!(check(&[backwards]), Unknown { source } if source.contains("before thisUpdate"))
        );
        for days in [4, 5, 6] {
            let date = at.plus_days(days);
            assert_eq!(
                matches!(check(&[list(date, &[], &[])]), Good { .. }),
                days <= 5
            );
            confirmed(list(date, from_ref(&listed), &[]));
        }
        confirmed(list(at, from_ref(&hold), &[]));
        doubtful(list(at.plus_days(6), &[hold], &[]));
        doubtful(list(at.plus_days(6), from_ref(&later), &[]));
        doubtful(list(at, from_ref(&later), &[]));
        let mut bad = list(at.plus_days(6), from_ref(&listed), &[]);
        *bad.der.last_mut().unwrap() ^= 1;
        doubtful(bad);
        for entries in [[later.clone(), listed.clone()], [listed, later]] {
            assert!(matches!(
                check(&[list(at.plus_days(1), &entries, &[])]),
                Revoked { .. }
            ));
        }
    }

    #[test]
    fn a_list_must_fit_the_certificate_and_its_issuer() {
        let (key, name, ca, at) = issuer();
        let build = |serial: &[u8], signer: &Signer, extensions: Vec<Vec<u8>>| {
            build::certificate(
                &build::CertTemplate {
                    serial: serial.to_vec(),
                    issuer: name.clone(),
                    subject: name.clone(),
                    not_before: at.plus_days(-5),
                    not_after: at.plus_days(5),
                    spki: signer.spki().unwrap(),
                    extensions,
                },
                ALG,
                signer,
            )
            .unwrap()
        };
        let check = |cert: &[u8], issuer: &[u8], list: LabeledDer| {
            check_revocation(cert, issuer, &[list], &[], AT).unwrap()
        };
        let clean = |signer: &Signer, ext: &[Vec<u8>]| crl(signer, &name, at, &[], ext);
        let leaf = build(&[3], &key, vec![build::ext_basic_constraints(false, None)]);
        assert!(matches!(check(&leaf, &ca, clean(&key, &[])), Good { .. }));
        // Same names, another key: the supplied issuer did not issue the certificate.
        let other = Signer::Soft(PKey::generate_ed25519().unwrap());
        let impostor = build(&[1], &other, vec![build::ext_basic_constraints(true, None)]);
        assert!(matches!(
            check(&leaf, &impostor, clean(&other, &[])),
            Unknown { .. }
        ));
        // The issuer may sign certificates but not lists.
        let no_lists = vec![
            build::ext_basic_constraints(true, None),
            build::ext_key_usage(&[5]),
        ];
        let no_lists = build(&[1], &key, no_lists);
        assert!(matches!(
            check(&leaf, &no_lists, clean(&key, &[])),
            Unknown { .. }
        ));
        // A partition says nothing about a certificate that names no distribution point.
        let a = point(b"http://example.test/a");
        assert!(matches!(
            check(&leaf, &ca, clean(&key, &[idp(a)])),
            Unknown { .. }
        ));
        // Lists limited to users or to CAs, and distribution points that are directory names.
        let users = || clean(&key, &[idp(implicit_prim(1, &[255]))]);
        let cas = || clean(&key, &[idp(implicit_prim(2, &[255]))]);
        assert!(matches!(check(&leaf, &ca, users()), Good { .. }));
        assert!(matches!(check(&leaf, &ca, cas()), Unknown { .. }));
        assert!(matches!(check(&ca, &ca, users()), Unknown { .. }));
        assert!(matches!(check(&ca, &ca, cas()), Good { .. }));
        let directory = |cn: &str| {
            let n = super::tests::name(&[("CN".into(), cn.into())]).unwrap();
            explicit(0, &implicit_cons(0, &explicit(4, &n)))
        };
        let points = seq(&[seq(&[directory("A")])]);
        let named = build(&[3], &key, vec![extension("2.5.29.31", false, &points)]);
        for (cn, good) in [("A", true), ("B", false)] {
            let status = check(&named, &ca, clean(&key, &[idp(directory(cn))]));
            assert_eq!(matches!(status, Good { .. }), good, "{cn}");
        }
    }

    #[test]
    fn a_ca_above_the_target_is_reported_when_a_list_names_it() {
        use crate::{codes, model::*};
        let (key, root_name, root, at) = issuer();
        let sub = Signer::Soft(PKey::generate_ed25519().unwrap());
        let sub_name = name(&[("CN".into(), "Sub CA".into())]).unwrap();
        let issue = |serial, issuer: &[u8], subject: &[u8], spki: &Signer, ca, signer: &Signer| {
            build::certificate(
                &build::CertTemplate {
                    serial: vec![serial],
                    issuer: issuer.to_vec(),
                    subject: subject.to_vec(),
                    not_before: at.plus_days(-5),
                    not_after: at.plus_days(5),
                    spki: spki.spki().unwrap(),
                    extensions: vec![build::ext_basic_constraints(ca, None)],
                },
                ALG,
                signer,
            )
            .unwrap()
        };
        let sub_ca = issue(4, &root_name, &sub_name, &sub, true, &key);
        let leaf_name = name(&[("CN".into(), "Leaf".into())]).unwrap();
        let leaf = issue(5, &sub_name, &leaf_name, &sub, false, &sub);
        let anchors = [ResolvedAnchor {
            spec: "test".into(),
            certificates: vec![LabeledDer::new("root", root)],
            ..Default::default()
        }];
        let opaque = [extension("1.2.3.4", true, &null())];
        let named = [seq(&[int(4), time(at)])];
        for (entries, expected) in [(&[][..], 0), (&named, 1)] {
            let list = [crl(&key, &root_name, at, entries, &opaque)];
            let v = super::super::chain::validate_chain(
                &ChainRequest {
                    target_der: &leaf,
                    untrusted_der: from_ref(&sub_ca),
                    anchors: &anchors,
                    crls: &list,
                    ..Default::default()
                },
                &ValidationOptions {
                    at: AtTime::Fixed(AT.into()),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(v.nodes.len(), 3, "{v:?}");
            let named = v
                .signals
                .iter()
                .filter(|s| {
                    s.code == codes::REVOCATION_UNKNOWN && s.params["subject"].contains("Sub CA")
                })
                .count();
            assert_eq!(named, expected, "{:?}", v.signals);
        }
    }

    #[test]
    fn only_a_genuine_consistent_answer_is_good() {
        let (key, name, cert, at) = issuer();
        let entry = |tag| {
            seq(&[
                cert_id(&key, &name, 3),
                implicit_prim(tag, &[]),
                gentime(at),
            ])
        };
        let check = |signer: &Signer, entries: &[Vec<u8>]| {
            let answer = response(signer, &name, at, entries, &[]);
            check_revocation(&cert, &cert, &[], &[answer], AT).unwrap()
        };
        let stranger = Signer::Soft(PKey::generate_ed25519().unwrap());
        assert!(matches!(check(&key, &[entry(0)]), Good { .. }));
        assert!(matches!(check(&stranger, &[entry(0)]), Unknown { .. }));
        assert!(matches!(check(&key, &[entry(2)]), Unknown { .. }));
        for entries in [[entry(0), entry(2)], [entry(2), entry(0)]] {
            assert!(matches!(check(&key, &entries), Unknown { .. }));
        }
        // Without nextUpdate, an old answer still proves a permanent revocation.
        let old = at.plus_days(-2);
        let revoked = seq(&[
            cert_id(&key, &name, 3),
            implicit_cons(1, &gentime(old)),
            gentime(old),
        ]);
        let answer = response(&key, &name, old, &[revoked], &[]);
        let status = check_revocation(&cert, &cert, &[], &[answer], AT).unwrap();
        assert!(matches!(status, Revoked { .. }), "{status:?}");
    }

    #[test]
    fn later_revocations_retain_all_notes_and_prioritize_compromise() {
        let (key, name, cert, at) = issuer();
        let this = at.plus_days(2);
        let next = at.plus_days(3);
        let list = |reason: &str| {
            let entry = build::RevokedSpec {
                serial: vec![3],
                at: at.plus_days(1),
                reason: reason.into(),
            };
            let der = build::crl(&name, &[1; 20], this, next, 1, &[entry], ALG, &key).unwrap();
            LabeledDer::new(reason, der)
        };
        for reason in [
            "keyCompromise",
            "cACompromise",
            "aACompromise",
            "unspecified",
        ] {
            let mut lists = [list("superseded"), list(reason)];
            for _ in 0..2 {
                let r = check_detailed(&cert, &cert, &lists, &[], AT).unwrap();
                assert!(matches!(r.status, Good { source } if source.origin == reason));
                let note = r.note.unwrap();
                let text = if reason == "unspecified" {
                    "no readable reason"
                } else {
                    reason
                };
                assert!(
                    note.find(&format!("({text})")).unwrap() < note.find("(superseded)").unwrap()
                );
                lists.reverse();
            }
        }
    }

    fn response(
        key: &Signer,
        name: &[u8],
        produced: UtcTime,
        entries: &[Vec<u8>],
        certs: &[Vec<u8>],
    ) -> LabeledDer {
        let tbs = seq(&[explicit(1, name), gentime(produced), seq(entries)]);
        let mut fields = vec![
            tbs.clone(),
            ALG.alg_id(),
            bits(&key.sign(ALG, &tbs).unwrap()),
        ];
        if !certs.is_empty() {
            fields.push(explicit(0, &seq(certs)));
        }
        LabeledDer::new(
            "ocsp",
            seq(&[
                enumerated(0),
                explicit(
                    0,
                    &seq(&[oid("1.3.6.1.5.5.7.48.1.1"), octet(&seq(&fields))]),
                ),
            ]),
        )
    }

    fn cert_id(key: &Signer, name: &[u8], serial: u64) -> Vec<u8> {
        seq(&[
            alg_null("1.3.14.3.2.26"),
            octet(&openssl::sha::sha1(name)),
            octet(&keys::key_id(&key.spki().unwrap()).unwrap()),
            int(serial),
        ])
    }

    #[test]
    fn ocsp_certificate_ids_may_use_any_sha2_digest() {
        let (key, name, cert, at) = issuer();
        let key_bits = {
            let spki = key.spki().unwrap();
            spki[spki.len() - 32..].to_vec()
        };
        for (alg, md) in [
            ("2.16.840.1.101.3.4.2.1", MessageDigest::sha256()),
            ("2.16.840.1.101.3.4.2.2", MessageDigest::sha384()),
            ("2.16.840.1.101.3.4.2.3", MessageDigest::sha512()),
        ] {
            let hash = |d: &[u8]| octet(&openssl::hash::hash(md, d).unwrap());
            let id = seq(&[alg_null(alg), hash(&name), hash(&key_bits), int(3)]);
            let entry = seq(&[id, implicit_cons(1, &gentime(at)), gentime(at)]);
            let answer = response(&key, &name, at, &[entry], &[]);
            let good = crl(&key, &name, at, &[], &[]);
            let status = check_revocation(&cert, &cert, &[good], &[answer], AT).unwrap();
            assert!(matches!(status, Revoked { .. }), "{alg} {status:?}");
        }
    }

    #[test]
    fn a_later_compromise_survives_unusable_evidence() {
        let (key, name, cert, at) = issuer();
        let list = |from: i64, to: i64, entries: &[build::RevokedSpec]| {
            let der = build::crl(
                &name,
                &[1; 20],
                at.plus_days(from),
                at.plus_days(to),
                1,
                entries,
                ALG,
                &key,
            )
            .unwrap();
            LabeledDer::new("crl", der)
        };
        let entry = |day: i64, reason: &str| {
            [build::RevokedSpec {
                serial: vec![3],
                at: at.plus_days(day),
                reason: reason.into(),
            }]
        };
        // A response that names the certificate but is signed by a stranger.
        let stranger = Signer::Soft(PKey::generate_ed25519().unwrap());
        let listed = seq(&[
            cert_id(&key, &name, 3),
            implicit_cons(1, &gentime(at)),
            gentime(at),
        ]);
        let forged = [response(&stranger, &name, at, &[listed], &[])];
        // Issued while the certificate was valid, and after it expired (day 5).
        for (from, reason, expected) in [
            (3, "keyCompromise", true),
            (3, "superseded", false),
            (6, "keyCompromise", true),
            (6, "superseded", false),
        ] {
            let crls = [list(from, from + 1, &entry(2, reason))];
            for ocsp in [&[][..], &forged] {
                let r = check_detailed(&cert, &cert, &crls, ocsp, AT).unwrap();
                assert_eq!(r.compromise, expected, "{from} {reason}");
                if let Unknown { source } = &r.status {
                    assert!(source.contains(reason), "{source}");
                }
                assert_eq!(
                    matches!(r.status, Good { .. }),
                    from == 3 && ocsp.is_empty(),
                    "{from} {reason}"
                );
            }
        }
        // The issuer's own list counts here even when another rule makes it unusable.
        let reason = extension("2.5.29.21", false, &enumerated(1));
        let opaque = [extension("1.2.3.4", true, &null())];
        for (signer, day, expected) in [
            (&key, 2, true),
            (&key, -2, true),
            (&stranger, 2, false),
            (&stranger, -2, false),
        ] {
            let entries = [seq(&[
                int(3),
                time(at.plus_days(day)),
                seq(from_ref(&reason)),
            ])];
            let unusable = crl(signer, &name, at.plus_days(3), &entries, &opaque);
            let r = check_detailed(&cert, &cert, &[unusable], &[], AT).unwrap();
            assert!(matches!(r.status, Unknown { .. }));
            assert_eq!(r.compromise, expected);
            assert!(r.listed);
        }
        // Nothing here shows that a hold was lifted, so an expired list with one still counts.
        let check = |lists: &[LabeledDer]| check_revocation(&cert, &cert, lists, &[], AT).unwrap();
        for good in [list(-4, 1, &[]), list(0, 1, &[])] {
            both_orders([good, list(-3, -1, &entry(-3, "certificateHold"))], |l| {
                assert!(matches!(check(l), Revoked { .. }))
            });
        }
    }

    #[test]
    fn rejected_crl_tracks_certificate_issuer_in_entry_order() {
        let (key, ca, cert, at) = issuer();
        let indirect = idp(implicit_prim(4, &[255]));
        let directory = |cn: &str| explicit(4, &name(&[("CN".into(), cn.into())]).unwrap());
        let foreign = seq(&[directory("Other CA")]);
        let own = seq(&[explicit(4, &ca)]);
        let both = seq(&[directory("Other CA"), directory("TEST CA")]);
        let unreadable = null();
        let dns = seq(&[implicit_prim(2, b"example.test")]);
        for (issuers, expected) in [
            ([None, Some(&foreign), None], false),
            ([Some(&foreign), None, None], false),
            ([None, None, Some(&foreign)], true),
            ([None, None, None], true),
            ([Some(&foreign), Some(&own), None], true),
            ([None, Some(&own), None], true),
            ([Some(&foreign), Some(&both), None], true),
            ([Some(&foreign), Some(&unreadable), None], true),
            ([Some(&foreign), Some(&dns), None], true),
        ] {
            let entries: Vec<_> = (2..=4)
                .zip(issuers)
                .map(|(serial, issuer)| {
                    let mut exts = vec![extension("2.5.29.21", false, &enumerated(1))];
                    if let Some(value) = issuer {
                        exts.push(extension("2.5.29.29", true, value));
                    }
                    seq(&[int(serial), time(at), seq(&exts)])
                })
                .collect();
            let list = crl(&key, &ca, at, &entries, from_ref(&indirect));
            let r = check_detailed(&cert, &cert, &[list], &[], AT).unwrap();
            assert!(matches!(r.status, Unknown { source } if source.contains("keyCompromise")));
            assert!(r.listed);
            assert_eq!(r.compromise, expected, "{issuers:?}");
        }

        // Two issuers can list the same serial on the same date.
        let entry = |serial, value: &[u8]| {
            seq(&[
                int(serial),
                time(at),
                seq(&[extension("2.5.29.29", true, value)]),
            ])
        };
        let entries = [entry(3, &foreign), entry(4, &own), seq(&[int(3), time(at)])];
        let list = crl(&key, &ca, at, &entries, from_ref(&indirect));
        let r = check_detailed(&cert, &cert, &[list], &[], AT).unwrap();
        assert!(r.compromise);
    }

    #[test]
    fn ocsp_checks_every_matching_cert_id() {
        let (key, name, cert, at) = issuer();
        let id = cert_id(&key, &name, 3);
        let single = |status| seq(&[id.clone(), status, gentime(at.plus_days(1))]);
        let check = |entries: &[Vec<u8>]| {
            let o = response(&key, &name, at.plus_days(1), entries, &[]);
            assert_eq!(
                super::super::parse::ocsp_info(&o.der).unwrap().responses[0].serial_hex,
                "03"
            );
            check_revocation(&cert, &cert, &[], &[o], AT).unwrap()
        };
        let good = single(implicit_prim(0, &[]));
        let later = single(implicit_cons(1, &gentime(at.plus_days(1))));
        let revoked = single(implicit_cons(1, &gentime(at)));
        assert!(matches!(check(from_ref(&good)), Good { .. }));
        assert!(matches!(check(from_ref(&later)), Good { .. }));
        for (mut entries, has_revocation) in
            [([good, later.clone()], false), ([later, revoked], true)]
        {
            for _ in 0..2 {
                let result = check(&entries);
                assert_eq!(matches!(result, Revoked { .. }), has_revocation);
                assert_eq!(matches!(result, Unknown { .. }), !has_revocation);
                entries.reverse();
            }
        }
    }

    #[test]
    fn ocsp_distinguishes_unreadable_data_from_an_unrelated_answer() {
        let (key, name, cert, at) = issuer();
        let check =
            |answers: &[LabeledDer]| check_revocation(&cert, &cert, &[], answers, AT).unwrap();
        let answer = |serial, status, date, certs: &[Vec<u8>]| {
            let entry = seq(&[cert_id(&key, &name, serial), status, date]);
            response(&key, &name, at, &[entry], certs)
        };
        let good = answer(3, implicit_prim(0, &[]), gentime(at), &[]);
        let revoked = implicit_cons(1, &gentime(at));
        let other = answer(4, revoked.clone(), gentime(at), &[]);
        let fractional = crate::create::derw::tlv(0x18, b"20240102000000.1Z");
        let opaque = answer(3, revoked.clone(), fractional, &[]);
        assert!(OcspResponse::from_der(&opaque.der).unwrap().basic().is_ok());
        assert!(
            matches!(check(from_ref(&opaque)), Unknown {source} if source.contains("could not be decoded"))
        );
        assert!(
            matches!(check(from_ref(&other)), Unknown {source} if source.contains("no answer"))
        );
        both_orders([good.clone(), other], |answers| {
            assert!(matches!(check(answers), Good { .. }))
        });
        both_orders([good.clone(), opaque.clone()], |answers| {
            assert!(matches!(check(answers), Unknown { .. }))
        });

        // OpenSSL accepts this extra certificate. Its long serial exceeds the
        // x509-cert decoder's limit and must not hide the signed answer.
        let extra = build::certificate(
            &build::CertTemplate {
                serial: vec![1; 24],
                issuer: name.clone(),
                subject: name.clone(),
                not_before: at.plus_days(-1),
                not_after: at.plus_days(1),
                extensions: vec![],
                spki: key.spki().unwrap(),
            },
            ALG,
            &key,
        )
        .unwrap();
        let listed = answer(3, revoked, gentime(at), &[extra]);
        assert_eq!(
            super::super::parse::ocsp_info(&listed.der)
                .unwrap()
                .responses[0]
                .status,
            "revoked"
        );
        for second in [good, opaque] {
            both_orders([listed.clone(), second], |answers| {
                assert!(matches!(check(answers), Revoked { .. }))
            });
        }
    }

    #[test]
    fn ocsp_expiry_and_chronology_apply_to_direct_and_delegated_answers() {
        let (ca, issuer_name, issuer, at) = issuer();
        let delegate = Signer::Soft(PKey::generate_ed25519().unwrap());
        let responder = name(&[("CN".into(), "Responder".into())]).unwrap();
        let issue = |serial, subject: Vec<u8>, extensions| {
            build::certificate(
                &build::CertTemplate {
                    serial: vec![serial],
                    issuer: issuer_name.clone(),
                    subject,
                    not_before: at.plus_days(-1),
                    not_after: at.plus_days(if serial == 7 { 2 } else { 4 }),
                    extensions,
                    spki: delegate.spki().unwrap(),
                },
                ALG,
                &ca,
            )
            .unwrap()
        };
        let leaf = issue(
            7,
            name(&[("CN".into(), "Leaf".into())]).unwrap(),
            vec![build::ext_basic_constraints(false, None)],
        );
        let authorized = issue(
            8,
            responder.clone(),
            vec![build::ext_eku(&["1.3.6.1.5.5.7.3.9"], false)],
        );
        let unauthorized = issue(
            9,
            responder.clone(),
            vec![build::ext_basic_constraints(false, None)],
        );
        let check =
            |answers: &[LabeledDer]| check_revocation(&leaf, &issuer, &[], answers, AT).unwrap();
        let single = |status, date| seq(&[cert_id(&ca, &issuer_name, 7), status, gentime(date)]);
        let revoked = |date| implicit_cons(1, &gentime(date));
        let good = implicit_prim(0, &[]);
        let valid = response(&ca, &issuer_name, at, &[single(good.clone(), at)], &[]);
        let doubtful = |bad| {
            both_orders([valid.clone(), bad], |items| {
                assert!(matches!(check(items), Unknown { .. }))
            })
        };
        let after = at.plus_days(3);
        doubtful(response(
            &delegate,
            &responder,
            after,
            &[single(revoked(at), after)],
            &[unauthorized],
        ));
        for (key, name, certs) in [
            (&ca, &issuer_name, vec![]),
            (&delegate, &responder, vec![authorized]),
        ] {
            let answer = |status, this, produced| {
                response(key, name, produced, &[single(status, this)], &certs)
            };
            for days in [1, 2, 3] {
                let date = at.plus_days(days);
                let unlisted = answer(good.clone(), date, date);
                assert_eq!(matches!(check(&[unlisted]), Good { .. }), days <= 2);
                for this in [at, date] {
                    let listed = answer(revoked(at), this, date);
                    both_orders([valid.clone(), listed], |items| {
                        let result = check(items);
                        assert!(matches!(result, Revoked { .. }), "{result:?}");
                    });
                }
            }
            assert!(matches!(
                check(&[answer(good.clone(), at, after)]),
                Unknown { .. }
            ));
            doubtful(answer(revoked(at.plus_days(1)), after, after));
            doubtful(answer(revoked(at.plus_days(1)), at, at));
            doubtful(answer(revoked(at), after, at));
            doubtful(answer(revoked(at), at, UtcTime::now().plus_days(1)));
            let hold = implicit_cons(1, &[gentime(at), explicit(0, &enumerated(6))].concat());
            doubtful(answer(hold, after, after));
            let bad_key = Signer::Soft(PKey::generate_ed25519().unwrap());
            doubtful(response(
                &bad_key,
                name,
                after,
                &[single(revoked(at), after)],
                &certs,
            ));
        }
    }
}
