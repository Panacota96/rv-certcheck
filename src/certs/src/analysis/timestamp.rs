//! OWNER: A. RFC 3161 token verification (CMS via OpenSSL, TSTInfo by a lenient DER walk).
//!
//! TSTInfo is read with the same lenient approach as the template's parser in `rv-certcheck-core::trust`
//! (`parse_tst_info`: a bounds-checked DER walk, genTime accepted with fractional seconds, which strict
//! GeneralizedTime decoders such as x509-tsp's reject). That parser is private to core and core depends on this
//! crate, so it cannot be called from here; this one covers the same fields plus policy, serial, accuracy,
//! ordering, nonce and TSA name, and core can switch to it.
//!
//! Verification steps, each reported separately:
//! 1. TimeStampResp status is granted / grantedWithMods (a bare token has none);
//! 2. select the TSA certificate by issuer and serial or subject key identifier;
//! 3. verify the CMS signature with that certificate alone and check any TSTInfo.tsa against it;
//! 4. the ESS signing-certificate(-v2) attribute names the signer certificate (hash compared);
//! 5. the TSA certificate's chain is valid at genTime for the purpose timestamping (OpenSSL's
//!    X509_PURPOSE_TIMESTAMP_SIGN: critical EKU timeStamping only), via [`super::chain::validate_chain`];
//! 6. genTime is inside the TSA certificate's validity period;
//! 7. with data (or a caller's [`ImprintCheck`] against a paired evidence file): its digest equals the message
//!    imprint. Without it the token is valid but not linked to any file (`imprint_checked=no`).
use super::parse::cert_info;
use super::util::*;
use crate::model::*;
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::stack::Stack;
use openssl::x509::X509;
use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName as TsaName};

const OID_ESS_SIGNING_CERT: &str = "1.2.840.113549.1.9.16.2.12";
const OID_ESS_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA1: &str = "1.3.14.3.2.26";

fn pki_status(n: i64) -> String {
    match n {
        0 => "granted",
        1 => "grantedWithMods",
        2 => "rejection",
        3 => "waiting",
        4 => "revocationWarning",
        5 => "revocationNotification",
        _ => return format!("status-{n}"),
    }
    .into()
}

/// What the SignerInfo says about its signer and its ESS attribute.
#[derive(Default)]
struct SignerFacts {
    /// Match the X.509 name itself. Display strings can lose RDN boundaries.
    issuer_serial: Option<(openssl::x509::X509Name, String)>,
    ski_hex: Option<String>,
    /// (hash algorithm OID, hash) from signingCertificate(V2).
    ess: Option<(String, Vec<u8>)>,
}

fn signer_facts(token: &[u8]) -> (Vec<Vec<u8>>, SignerFacts) {
    use der::{Decode, Encode};
    let mut certs = vec![];
    let mut f = SignerFacts::default();
    let Some(sd) = cms::content_info::ContentInfo::from_der(token)
        .ok()
        .and_then(|ci| ci.content.decode_as::<cms::signed_data::SignedData>().ok())
    else {
        return (certs, f);
    };
    for c in sd.certificates.iter().flat_map(|s| s.0.iter()) {
        if let cms::cert::CertificateChoices::Certificate(c) = c
            && let Ok(d) = c.to_der()
        {
            certs.push(d);
        }
    }
    let Some(si) = sd.signer_infos.0.iter().next() else {
        return (certs, f);
    };
    match &si.sid {
        cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(is) => {
            f.issuer_serial = is
                .issuer
                .to_der()
                .ok()
                .and_then(|d| openssl::x509::X509Name::from_der(&d).ok())
                .map(|issuer| (issuer, int_hex(is.serial_number.as_bytes())));
        }
        cms::signed_data::SignerIdentifier::SubjectKeyIdentifier(k) => {
            f.ski_hex = Some(hex(k.0.as_bytes()));
        }
    }
    for attr in si.signed_attrs.iter().flat_map(|a| a.iter()) {
        let oid = attr.oid.to_string();
        let v2 = oid == OID_ESS_SIGNING_CERT_V2;
        if !(v2 || oid == OID_ESS_SIGNING_CERT) {
            continue;
        }
        let Some(val) = attr.values.iter().next().and_then(|v| v.to_der().ok()) else {
            continue;
        };
        // SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF ESSCertID(v2), policies OPTIONAL }
        // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT sha256, certHash OCTET STRING, ... }
        // ESSCertID   ::= SEQUENCE { certHash OCTET STRING (SHA-1), issuerSerial OPTIONAL }
        let parsed = (|| {
            let (outer, _) = tlv(&val)?;
            let (list, _) = tlv(outer.content)?;
            let (first, _) = tlv(list.content)?;
            if outer.tag != 0x30 || list.tag != 0x30 || first.tag != 0x30 {
                return None;
            }
            let fields = children(first.content);
            let mut alg = if v2 {
                OID_SHA256.to_string()
            } else {
                OID_SHA1.to_string()
            };
            let mut i = 0;
            if fields.first()?.tag == 0x30 {
                let (o, _) = tlv(fields[0].content)?;
                if !v2 || o.tag != 0x06 {
                    return None;
                }
                alg = oid_text(o.content)?;
                i = 1;
            }
            let h = fields.get(i)?;
            (h.tag == 0x04).then(|| (alg, h.content.to_vec()))
        })();
        if parsed.is_some() {
            f.ess = parsed;
            break;
        }
    }
    (certs, f)
}

/// Index of the signer among `certs`.
fn signer_index(certs: &[CertInfo], f: &SignerFacts) -> Option<usize> {
    certs.iter().position(|c| {
        f.issuer_serial.as_ref().is_some_and(|(i, s)| {
            &c.serial_hex == s
                && X509::from_der(&c.der)
                    .and_then(|cert| cert.issuer_name().try_cmp(i))
                    .is_ok_and(|cmp| cmp.is_eq())
        }) || f
            .ski_hex
            .as_ref()
            .is_some_and(|k| c.ski_hex.as_ref() == Some(k))
    })
}

/// Parses a TimeStampResp or a bare TimeStampToken. Returns the facts and the token (ContentInfo) bytes.
pub(crate) fn parse_token(der: &[u8]) -> CertResult<(TimestampInfo, Option<Vec<u8>>)> {
    let mut info = TimestampInfo {
        sha256: sha256_hex(der),
        ..Default::default()
    };
    let token: Option<&[u8]> = if let Some((status, tok)) = tsr_parts(der) {
        info.response_status = Some(pki_status(status));
        tok
    } else if signed_data_econtent_type(der).as_deref() == Some(OID_TST_INFO) {
        Some(tlv(der).map(|(t, _)| t.raw).unwrap_or(der))
    } else {
        return Err(parse_err(
            "timestamp",
            "neither a TimeStampResp nor a TimeStampToken",
        ));
    };
    let Some(token) = token else {
        return Ok((info, None));
    };
    let tst = signed_data_econtent(token).ok_or_else(|| parse_err("timestamp", "no TSTInfo"))?;
    fill_tst_info(tst, &mut info)?;
    let (cert_ders, facts) = signer_facts(token);
    let mut certs = vec![];
    for d in cert_ders {
        certs.push(cert_info(&d)?);
    }
    if let Some(i) = signer_index(&certs, &facts) {
        let s = certs.remove(i);
        certs.insert(0, s);
    }
    info.certificates = certs;
    Ok((info, Some(token.to_vec())))
}

fn fill_tst_info(der: &[u8], info: &mut TimestampInfo) -> CertResult<()> {
    let bad = |w: &str| parse_err("TSTInfo", w);
    let (seq, _) = tlv(der).ok_or_else(|| bad("not DER"))?;
    if seq.tag != 0x30 {
        return Err(bad("not a SEQUENCE"));
    }
    let f = children(seq.content);
    if f.len() < 5 {
        return Err(bad("too short"));
    }
    if f[1].tag != 0x06 {
        return Err(bad("bad policy"));
    }
    info.policy_oid = oid_text(f[1].content).ok_or_else(|| bad("bad policy"))?;
    if f[2].tag != 0x30 {
        return Err(bad("bad messageImprint"));
    }
    let mi = children(f[2].content);
    let alg = mi
        .first()
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| bad("bad messageImprint"))?;
    let (alg_oid, _) = tlv(alg.content).ok_or_else(|| bad("bad hash algorithm"))?;
    let hash_oid = oid_text(alg_oid.content).ok_or_else(|| bad("bad hash algorithm"))?;
    info.hash_algorithm = oid_long_name(&hash_oid).to_ascii_lowercase();
    let imprint = mi
        .get(1)
        .filter(|t| t.tag == 0x04)
        .ok_or_else(|| bad("bad imprint"))?;
    info.message_imprint_hex = hex(imprint.content);
    if f[3].tag != 0x02 {
        return Err(bad("bad serialNumber"));
    }
    info.serial_hex = token_int_hex(f[3].content);
    if f[4].tag != 0x18 {
        return Err(bad("bad genTime"));
    }
    info.gen_time = generalized_time(f[4].content).ok_or_else(|| bad("bad genTime"))?;
    for t in &f[5..] {
        match t.tag {
            0x30 => {
                let mut parts = vec![];
                for a in children(t.content) {
                    let n = a
                        .content
                        .iter()
                        .take(8)
                        .fold(0u64, |x, &b| (x << 8) | b as u64);
                    match a.tag {
                        0x02 => parts.push(format!("{n}s")),
                        0x80 => parts.push(format!("{n}ms")),
                        0x81 => parts.push(format!("{n}us")),
                        _ => {}
                    }
                }
                info.accuracy = Some(parts.join(" "));
            }
            0x01 => info.ordering = t.content.first().is_some_and(|b| *b != 0),
            0x02 => info.nonce_hex = Some(token_int_hex(t.content)),
            0xa0 => {
                info.tsa_name = tlv(t.content).map(|(g, _)| match g.tag {
                    0xa4 => format!("DirName:{}", name_der_string(g.content)),
                    0x86 => format!("URI:{}", String::from_utf8_lossy(g.content)),
                    0x82 => format!("DNS:{}", String::from_utf8_lossy(g.content)),
                    0x81 => format!("email:{}", String::from_utf8_lossy(g.content)),
                    _ => format!("#{}", hex(g.raw)),
                })
            }
            _ => {}
        }
    }
    Ok(())
}

/// RFC 3161 section 2.4.2. Compare GeneralName values with their tags intact.
/// Directory names use the same X.509 comparison as the signer identifier.
fn tsa_matches(tst: &[u8], signer: &CertInfo) -> bool {
    use der::{Decode, Encode};
    use openssl::x509::X509Name;
    let Some((seq, [])) = tlv(tst) else {
        return false;
    };
    let fields = children(seq.content);
    if fields.iter().map(|t| t.raw.len()).sum::<usize>() != seq.content.len() {
        return false;
    }
    let mut names = fields.iter().skip(5).filter(|t| t.tag == 0xa0);
    let Some(name) = names.next() else {
        return true;
    };
    if names.next().is_some() {
        return false;
    }
    let (Ok(name), Ok(cert)) = (
        TsaName::from_der(name.content),
        x509_cert::Certificate::from_der(&signer.der),
    ) else {
        return false;
    };
    let matches = |candidate: &TsaName| match (&name, candidate) {
        (TsaName::DirectoryName(a), TsaName::DirectoryName(b)) => {
            let decode = |n: &x509_cert::name::Name| X509Name::from_der(&n.to_der().ok()?).ok();
            decode(a)
                .zip(decode(b))
                .is_some_and(|(a, b)| a.try_cmp(&b).is_ok_and(|cmp| cmp.is_eq()))
        }
        (TsaName::DnsName(a), TsaName::DnsName(b)) => a.as_str().eq_ignore_ascii_case(b.as_str()),
        _ => name == *candidate,
    };
    let tbs = cert.tbs_certificate;
    matches(&TsaName::DirectoryName(tbs.subject.clone()))
        || tbs
            .get::<SubjectAltName>()
            .is_ok_and(|san| san.is_some_and(|(_, names)| names.0.iter().any(matches)))
}

pub fn verify_timestamp_token(
    token: &[u8],
    data: Option<&[u8]>,
    req: &ChainRequest,
    opts: &ValidationOptions,
) -> CertResult<TimestampVerdict> {
    let check = match data {
        Some(d) => {
            let (info, _) = parse_token(token)?;
            let md = openssl::hash::MessageDigest::from_name(&info.hash_algorithm);
            let matches = md
                .and_then(|md| openssl::hash::hash(md, d).ok())
                .is_some_and(|h| hex(&h) == info.message_imprint_hex);
            Some(ImprintCheck {
                file: "the data supplied".into(),
                matches,
            })
        }
        None => None,
    };
    verify_timestamp_token_checked(token, check.as_ref(), req, opts)
}

pub fn verify_timestamp_token_checked(
    token: &[u8],
    imprint: Option<&ImprintCheck>,
    req: &ChainRequest,
    opts: &ValidationOptions,
) -> CertResult<TimestampVerdict> {
    let (info, tok) = parse_token(token)?;
    let mut problems: Vec<String> = vec![];
    let mut v = TimestampVerdict {
        info: info.clone(),
        ..Default::default()
    };
    if let Some(s) = &info.response_status
        && s != "granted"
        && s != "grantedWithMods"
    {
        problems.push(format!("the TSA did not grant the request (status {s})"));
    }
    let mut tsa = None;
    if let Some(tok) = &tok {
        // 2. The signer certificate: embedded, else among the run's certificates.
        let (_, facts) = signer_facts(tok);
        let signer = info
            .certificates
            .first()
            .filter(|c| signer_index(std::slice::from_ref(*c), &facts) == Some(0));
        let signer: Option<CertInfo> = match signer {
            Some(c) => Some(c.clone()),
            None => {
                // Signer certificate not embedded: look among the run's certificates.
                let mut found = None;
                for d in req.untrusted_der {
                    if let Ok(c) = cert_info(d)
                        && signer_index(std::slice::from_ref(&c), &facts) == Some(0)
                    {
                        found = Some(c);
                        break;
                    }
                }
                found
            }
        };
        // 3. Verify TSTInfo with the selected TSA certificate only.
        let mut only = Stack::new().map_err(|e| crypto_err("stack", e))?;
        if let Some(c) = &signer {
            tsa = Some(c.subject.clone());
            if !signed_data_econtent(tok).is_some_and(|tst| tsa_matches(tst, c)) {
                problems.push(
                    "TSTInfo.tsa does not match the signer subject or a subjectAltName".into(),
                );
            }
            let x = X509::from_der(&c.der).map_err(|e| parse_err("TSA certificate", e))?;
            only.push(x).map_err(|e| crypto_err("stack", e))?;
        }
        let mut content = vec![];
        v.signature_valid = signer.is_some()
            && CmsContentInfo::from_der(tok)
                .and_then(|mut cms| {
                    cms.verify(
                        Some(&only),
                        None,
                        None,
                        Some(&mut content),
                        CMSOptions::NOVERIFY | CMSOptions::NOINTERN | CMSOptions::BINARY,
                    )
                })
                .is_ok();
        if !v.signature_valid {
            problems.push("the CMS signature over TSTInfo does not verify".into());
        } else if Some(&content[..]) != signed_data_econtent(tok) {
            v.signature_valid = false;
            problems.push("the signed content is not the token's TSTInfo".into());
        }
        // 4. ESS signing certificate.
        match (&signer, &facts.ess) {
            (None, _) => problems.push(
                "the TSA certificate is not in the token or among the material examined".into(),
            ),
            (Some(_), None) => {
                problems.push("the token has no ESS signing-certificate attribute".into())
            }
            (Some(c), Some((alg, h))) => {
                let md = openssl::asn1::Asn1Object::from_str(alg)
                    .ok()
                    .and_then(|o| openssl::hash::MessageDigest::from_nid(o.nid()));
                let ok = md
                    .and_then(|md| openssl::hash::hash(md, &c.der).ok())
                    .is_some_and(|d| d[..] == h[..]);
                if !ok {
                    problems.push("the ESS signing-certificate attribute does not name the signer certificate".into());
                }
            }
        }
        if let Some(c) = &signer {
            // 5. TSA chain at genTime, purpose timestamping.
            let mut untrusted: Vec<Vec<u8>> =
                info.certificates.iter().map(|c| c.der.clone()).collect();
            untrusted.extend(req.untrusted_der.iter().cloned());
            let creq = ChainRequest {
                target_der: &c.der,
                untrusted_der: &untrusted,
                anchors: req.anchors,
                crls: req.crls,
                ocsp: req.ocsp,
                signing_time: Some(info.gen_time.clone()),
            };
            let copts = ValidationOptions {
                at: AtTime::Fixed(info.gen_time.clone()),
                purpose: Purpose::Timestamping,
                ..opts.clone()
            };
            let chain = super::chain::validate_chain(&creq, &copts)?;
            if chain.status != ChainStatus::Valid {
                problems.push(format!(
                    "the TSA certificate chain is not valid at genTime {} for timestamping: {} (OpenSSL code {})",
                    info.gen_time,
                    chain
                        .errors
                        .iter()
                        .map(|e| format!("{} at depth {}", e.reason, e.depth))
                        .chain(
                            chain
                                .nodes
                                .iter()
                                .filter(|n| matches!(n.revocation, Some(RevocationStatus::Revoked { .. })))
                                .map(|n| format!("{} revoked", n.cert.subject))
                        )
                        .collect::<Vec<_>>()
                        .join("; "),
                    chain.openssl_code
                ));
            }
            // RFC 3161 section 4 also limits which later revocations leave a token valid.
            problems.extend(compromised(&chain));
            // 6. genTime inside the TSA certificate's validity.
            let g = rfc3339_to_epoch(&info.gen_time)?;
            if g < rfc3339_to_epoch(&c.not_before)? || g > rfc3339_to_epoch(&c.not_after)? {
                problems.push(format!(
                    "genTime {} is outside the TSA certificate's validity ({} to {})",
                    info.gen_time, c.not_before, c.not_after
                ));
            }
            v.signer_chain = Some(chain);
        }
    } else {
        problems.push("the response holds no timestamp token".into());
    }
    // 7. Message imprint (compared by the caller with the paired file).
    if let Some(c) = imprint {
        v.imprint_matches = Some(c.matches);
        v.imprint_file = Some(c.file.clone());
        if !c.matches {
            problems.push(format!(
                "imprint does not match {} (its {} digest differs from the token's message imprint)",
                c.file, info.hash_algorithm
            ));
        }
    }
    if problems.is_empty() {
        v.signals.push(
            Signal::of(codes::TIMESTAMP_TOKEN_VALID)
                .with("gen_time", &info.gen_time)
                .with("tsa", tsa.unwrap_or_else(|| "an unidentified TSA".into()))
                .with("policy", &info.policy_oid)
                .with("hash_algorithm", &info.hash_algorithm)
                .with(
                    "imprint_checked",
                    if imprint.is_some() { "yes" } else { "no" },
                )
                .with(
                    "imprint_file",
                    imprint
                        .map(|c| c.file.clone())
                        .unwrap_or_else(|| "none".into()),
                ),
        );
    } else {
        v.signals
            .push(Signal::of(codes::TIMESTAMP_TOKEN_INVALID).with("reason", problems.join("; ")));
    }
    if let Some(c) = &v.signer_chain {
        for s in &c.signals {
            if !v.signals.contains(s) {
                v.signals.push(s.clone());
            }
        }
    }
    Ok(v)
}

/// Listings that rule out the token, including those for CAs in the TSA chain.
fn compromised(chain: &ChainVerdict) -> impl Iterator<Item = String> {
    chain.nodes.iter().filter(|n| n.compromise).map(|n| {
        let evidence = match (&n.revocation_note, &n.revocation) {
            (Some(note), _) => note.as_str(),
            (None, Some(RevocationStatus::Unknown { source })) => source.as_str(),
            _ => "see the revocation evidence",
        };
        format!(
            "{} is listed as revoked for a reason that rules out earlier tokens: {evidence}",
            n.cert.subject
        )
    })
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
    use openssl::{pkey::PKey, rsa::Rsa, sha::sha256};

    #[test]
    fn token_names_and_labels_follow_the_selected_signer() {
        let at = UtcTime::parse_rfc3339("2024-01-02T00:00:00Z").unwrap();
        let ca = Signer::Soft(PKey::generate_ed25519().unwrap());
        let signer = Signer::Soft(PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap());
        let ski = keys::key_id(&signer.spki().unwrap()).unwrap();
        let cn = |value: &str| name(&[("CN".into(), value.into())]).unwrap();
        let issuer = cn("Root");
        let subject = cn("Selected TSA");
        let dns = implicit_prim(2, b"tsa.example");
        let directory = explicit(4, &cn("Alternative"));
        let issue = |serial, subject, key: &Signer, extensions| {
            build::certificate(
                &build::CertTemplate {
                    serial: vec![serial],
                    issuer: issuer.clone(),
                    subject,
                    not_before: at.plus_days(-1),
                    not_after: at.plus_days(1),
                    extensions,
                    spki: key.spki().unwrap(),
                },
                SigAlg::Ed25519,
                &ca,
            )
            .unwrap()
        };
        let root = issue(
            1,
            issuer.clone(),
            &ca,
            vec![build::ext_basic_constraints(true, None)],
        );
        let cert = issue(
            2,
            subject.clone(),
            &signer,
            vec![
                build::ext_ski(&ski),
                build::ext_eku(&["1.3.6.1.5.5.7.3.8"], true),
                extension("2.5.29.17", false, &seq(&[dns.clone(), directory.clone()])),
            ],
        );
        let anchors = [ResolvedAnchor {
            spec: "test".into(),
            certificates: vec![LabeledDer::new("root", root.clone())],
            ..Default::default()
        }];
        let token = |sid, tsa: Option<Vec<u8>>, embed: bool, key: &Signer| {
            let mut fields = vec![
                int(1),
                oid("1.2.3.4"),
                seq(&[alg_null(OID_SHA256), octet(&sha256(b"data"))]),
                int(1),
                gentime(at),
            ];
            if let Some(name) = tsa {
                fields.push(explicit(0, &name));
            }
            let tst = seq(&fields);
            let attr = |id, value| seq(&[oid(id), set_of(&[value])]);
            let attrs = set_of(&[
                attr("1.2.840.113549.1.9.3", oid(OID_TST_INFO)),
                attr("1.2.840.113549.1.9.4", octet(&sha256(&tst))),
                attr(
                    OID_ESS_SIGNING_CERT_V2,
                    seq(&[seq(&[seq(&[octet(&sha256(&cert))])])]),
                ),
            ]);
            let signature = key.sign(SigAlg::RsaSha256, &attrs).unwrap();
            let si = seq(&[
                int(if sid { 3 } else { 1 }),
                if sid {
                    implicit_prim(0, &ski)
                } else {
                    seq(&[issuer.clone(), int(2)])
                },
                alg_null(OID_SHA256),
                implicit_cons(0, content_of(&attrs)),
                alg_null("1.2.840.113549.1.1.1"),
                octet(&signature),
            ]);
            let mut certs = vec![root.clone()];
            if embed {
                certs.push(cert.clone());
            }
            let sd = seq(&[
                int(3),
                set_of(&[alg_null(OID_SHA256)]),
                seq(&[oid(OID_TST_INFO), explicit(0, &octet(&tst))]),
                implicit_cons(0, content_of(&set_of(&certs))),
                set_of(&[si]),
            ]);
            seq(&[oid(OID_SIGNED_DATA), explicit(0, &sd)])
        };
        let verify = |der: &[u8], pool: &[Vec<u8>]| {
            verify_timestamp_token(
                der,
                Some(b"data"),
                &ChainRequest {
                    anchors: &anchors,
                    untrusted_der: pool,
                    ..Default::default()
                },
                &ValidationOptions::default(),
            )
            .unwrap()
        };
        let label = cert_info(&cert).unwrap().subject;
        let mut pool = [root.clone(), cert.clone()];
        for ski_sid in [false, true] {
            for name in [
                None,
                Some(explicit(4, &subject)),
                Some(dns.clone()),
                Some(directory.clone()),
            ] {
                for embed in [false, true] {
                    let der = token(ski_sid, name.clone(), embed, &signer);
                    for _ in 0..2 {
                        let v = verify(&der, if embed { &[] } else { &pool });
                        assert!(v.signature_valid);
                        assert_eq!(
                            v.signals[0].code,
                            codes::TIMESTAMP_TOKEN_VALID,
                            "{:?}",
                            v.signals
                        );
                        assert_eq!(v.signals[0].params["tsa"], label);
                        pool.reverse();
                    }
                }
            }
            for other in [
                explicit(4, &issuer),
                implicit_prim(6, b"tsa.example"),
                implicit_prim(2, b"elsewhere.example"),
            ] {
                let v = verify(&token(ski_sid, Some(other), false, &signer), &pool);
                assert!(v.signature_valid);
                assert_eq!(v.signals[0].code, codes::TIMESTAMP_TOKEN_INVALID);
                assert!(v.signals[0].params["reason"].contains("TSTInfo.tsa"));
            }
            // Only four stated reasons leave earlier tokens valid.
            for (reason, valid) in [
                (None, false),
                (Some(0), true),
                (Some(1), false),
                (Some(3), true),
                (Some(4), true),
                (Some(5), true),
                (Some(6), false),
                (Some(9), false),
                (Some(11), false),
            ] {
                let later = UtcTime::parse_rfc3339("2024-01-02T06:00:00Z").unwrap();
                let mut info = gentime(later);
                let mut revoked = vec![int(2), time(later)];
                if let Some(code) = reason {
                    info.extend(explicit(0, &enumerated(code)));
                    revoked.push(seq(&[extension("2.5.29.21", false, &enumerated(code))]));
                }
                let alg = SigAlg::Ed25519;
                let list = |date, entries: &[Vec<u8>]| {
                    let mut fields = vec![
                        int(1),
                        alg.alg_id(),
                        issuer.clone(),
                        time(date),
                        time(at.plus_days(1)),
                    ];
                    if !entries.is_empty() {
                        fields.push(seq(entries));
                    }
                    LabeledDer::new("crl", build::signed(seq(&fields), alg, &ca).unwrap())
                };
                // OpenSSL needs a current list at genTime as well.
                let crls = vec![list(at, &[]), list(later, &[seq(&revoked)])];
                let id = seq(&[
                    alg_null("1.3.14.3.2.26"),
                    octet(&openssl::sha::sha1(&issuer)),
                    octet(&keys::key_id(&ca.spki().unwrap()).unwrap()),
                    int(2),
                ]);
                let entry = seq(&[id, implicit_cons(1, &info), gentime(later)]);
                let tbs = seq(&[explicit(1, &issuer), gentime(later), seq(&[entry])]);
                let ocsp = |alg, key| {
                    let basic = build::signed(tbs.clone(), alg, key).unwrap();
                    LabeledDer::new(
                        "ocsp",
                        seq(&[
                            enumerated(0),
                            explicit(0, &seq(&[oid("1.3.6.1.5.5.7.48.1.1"), octet(&basic)])),
                        ]),
                    )
                };
                let genuine = ocsp(SigAlg::Ed25519, &ca);
                // A forged response beside it must not hide the compromise.
                let forged = ocsp(SigAlg::RsaSha256, &signer);
                for (crls, ocsp) in [
                    (crls, vec![]),
                    (vec![], vec![genuine.clone()]),
                    (vec![], vec![genuine, forged]),
                ] {
                    let v = verify_timestamp_token(
                        &token(ski_sid, None, true, &signer),
                        Some(b"data"),
                        &ChainRequest {
                            anchors: &anchors,
                            crls: &crls,
                            ocsp: &ocsp,
                            ..Default::default()
                        },
                        &ValidationOptions::default(),
                    )
                    .unwrap();
                    let expected = if valid {
                        codes::TIMESTAMP_TOKEN_VALID
                    } else {
                        codes::TIMESTAMP_TOKEN_INVALID
                    };
                    assert_eq!(
                        compromised(v.signer_chain.as_ref().unwrap()).count(),
                        usize::from(!valid),
                        "{reason:?} {:?}",
                        v.signals
                    );
                    assert_eq!(v.signals[0].code, expected, "{reason:?} {:?}", v.signals);
                }
            }
            let v = verify(&token(ski_sid, None, true, &signer), &[]);
            let mut chain = v.signer_chain.unwrap();
            assert_eq!(compromised(&chain).count(), 0);
            chain.nodes.last_mut().unwrap().compromise = true;
            assert_eq!(chain.nodes.len(), 2);
            assert_eq!(compromised(&chain).count(), 1);
            let missing = verify(&token(ski_sid, None, false, &signer), &[]);
            assert!(!missing.signature_valid);
            let wrong = Signer::Soft(PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap());
            let v = verify(&token(ski_sid, None, true, &wrong), &pool);
            assert!(!v.signature_valid);
            assert_eq!(v.signals[0].code, codes::TIMESTAMP_TOKEN_INVALID);
        }
    }
}
