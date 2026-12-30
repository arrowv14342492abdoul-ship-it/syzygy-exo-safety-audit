#!/usr/bin/env node

// packages/syzygy-exo-safety-audit/bin/_syzygyLicenseClient.mjs
import crypto from "node:crypto";
import fs from "node:fs";
var CANON_ORIGIN = "https://syzygy-pqc.eu";
var LICENSE_ARTIFACT_CLASS = "SYZYGY-CUSTOMER-LICENSE-V1";
var CRL_ARTIFACT_CLASS = "SYZYGY-LICENSE-CRL-V1";
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_SPKI_DER_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
var DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MIIKMjALBglghkgBZQMEAxMDggohAEpJNujVwZ4zNQb37FiAZNPbV/80JXqxEIxU",
  "vQJ8Hfbbcbuh2TocUiMvSWjnG57rXdVl1PHa0BsshoYkoszx24ee7Zg6ozpV1EWu",
  "MGSBzcEArCHCqIb6Ja1JXHpwArighHv4TS3JK6VNcnWHS1qCeKjzQi/eAY0DbXZB",
  "qwVwetMULN9o4s88Jb3biHh6AUzVihCkg3q/DiHvWqIPlaVKMfEpr+4KqeCeq5n/",
  "9t+Rky7mzVL7diiystHXrxkwQLRuxnButLBVUcKBGzo6msU0Kl/RughelFjfHS7F",
  "fOa8DTM6BArzopkO6IWc4he8ntIUELFuFLT0L4k/GwPw9K/mp9e1hlBUD4Me2QLy",
  "4izSvcXd58ippihyADmVML2kpAKhZ5n0BbH2YD1qh2fQgUgNcWQlxjPZTIZulmAQ",
  "4WaC9pLamUFHXNA9dRzo7wiQSliDHygfTOAHf0GyUB7rAWlNEz4O3bk/KdGByRed",
  "PLIqlT8pmGJEQeDGxUY156qpvePlRJxfA8xNJm+dswSwnfJB/ZdGc2nSan86srek",
  "zegjnwfXpYnYO+pexNo358Mgoeqjx12G6Qt1jyyAaTxBY5E3Ds4w4Bc573S3JTk8",
  "837F1EQ+auy2gBj4ltg40d9BvNklBbD5GHkscr4x985wI8pRkRi+tIdidrt8d/ZI",
  "hcka1vkwfDmLYhcQ0IsrgCz4G/VWCPlKzk2nmzRE7AkbVMczsAp3EmP6LZTYuOv2",
  "HFKqbKCVK9Jcl8AHROa52OVxmFz4MzKn9ZaGHPDUYYDd22jX7KsLHf4mZfcApm4a",
  "h2TR2q+CdwozCLFIjZ2dL9xnpG692SSjasavWStc355PR0rffFz0j7pMDyvFdA2S",
  "HfM+D/UNddYEdAldSFR08BaA9dT4AHe9/96TM0pmyyZLr4+divin/s+eMazVHQAg",
  "VuJt2FZV8lVoymTTBTglZEBGp0M5Ox8+n6nq4tUMvZZL78za90XK4Xwbd22q/A6Q",
  "TjvXh6qWkUMhIZVogNbx6tEEB9Yg/XQHKFYsN0XFA4jNUFsANWUrdeaIKP43OUtC",
  "5pXXwBn8jf0HH9oC81baIXmyDA8ozWTWFGRuou/bqxzRALGwIaex1Eo8yy6NQgqG",
  "7CU52rPBjoMb3A1NrLpFuMONn1Fn8BegoqXq37KgXLfw+7E5i9GCcyl+lDm46Osj",
  "jBePL1NnQSNEftac/IFafzcBHW5nkrF7WZwcLXA9h2XWfrZ35Q556WRoqFkolpv2",
  "4MxobGFgjpL33ZcRIYNexKMIep4q6py+wpnU9WEmJISyVIKnkrVN7aqsTo/XSWWC",
  "o9ZmzO6uqAtpKQt/Ez5Pp5VC4Oe2tu15xP2bUAIw5yLaPY3HKAG08bDLe+I50tE+",
  "ADiyTyFlhdEPpN4T3QF58RZ9LwsncxfG7BLoY9qW29em6Kfu9/ZuFeINmKwz03dq",
  "MNwQS9PxQlm5xFS1tKhUGYiI+bA5XAI2UyKlc5Vwm1UyfwDveBo1LgZtfFCmEB9f",
  "jKOaXt7TcPAmmHZkgnSSMEzme+yGBUgdkyhfWQoJs8eQQWFDXpSUKKVZOWBoK2kc",
  "rohqTIyRwzNQGhncwtxF1JcWifQOzo8tCmMXxOyC0RQIWATCvP1hX1oTmzeP+YJv",
  "RhY2NHnt96It7Ld/066O4DDO/a+i68uOUVTEzZXh+XtZNSu7L5wEPgJdk+Fj+o6G",
  "NHtJewsmVT5xB6u4d5SWsKga1B3vYmlfDnSmUWvgjB7AGuJ4IljCi/ZslB6No6Xk",
  "BHUVDM1nTRwk4qUlDH6DiQ/Fofl+G9E0jHLFgrCHFrS3guegPQdqzSPHutEX5+Q/",
  "nHnEgZJy7LgLz2CLcXMDajmVUGgW0czYAEnYxS5oP7e7OMO9BLv9pE8lQ9n1w3Iu",
  "jZw48hERIoRjlgxRWrR5yZOgAKFe4hnZbecaiJZomFNyrgpd6FimHmlc5TGalukL",
  "ltD+3bsFMDEXHjEntEE1M0esibvoieN5mGSJJSuPofqaUeJdr/EYj2jwBGOt11Wl",
  "u0Y9dSj4+ykQWlas3B72YVVzT9iIL38EjCDmCUyz6INgPylUhk/eaS5AM2flj/+w",
  "MM/WuP9aBZTkcOyS4ODNSDt9rxN6PUv3hOTs+DZEukgFiDeva00yHQh/SgvvLQkn",
  "8gHgNZZtBwas8pwRqdpraUEENniYRuFUUbi0ojeSqcLTKWX5WeMeo2wW/cZTYsLe",
  "hJqwMtgqu+zAaQL9rNNWmuwWbP2lAdxHF8iEYWd6fI4UkdJCWZE3hqc8hELxN6pe",
  "WNrofqP1QCa64Sxh8xFLagLzl5GizqMGsOd7iHXPeIfZ59+CiSjrD2g353RtHwa3",
  "wvTQwBDpBXImBcZAR/E26RtPjUOVLX0fLVkR5L/nKQbFzOK/3xE6gm20+hnFMeyn",
  "0w2lk+Veu4bVvYvDLZ0tx8HrHFi5cDC5X59qYJJ9uw5eHbaEnQuBHW2WFEyQUzMW",
  "eYBlrXw4Ak4owdCDj8xb5gljYsztmqjfdXoC3h4cDcz/+yYC1mRiHB/QQtFWVbHp",
  "SWydy1SzF4yDmrvMYUPgVhsOd49rcsS8sdebaSXgQb1HxHIRBGBJf5HS8dp/Gz4M",
  "gnSWCjglSUwchvwWWkkiT6VB7pFc7Qf8jhBNuPhcIETu8qp/Hb+5Fuvuj2gPgADe",
  "LSRyeL6i7YpQR5zR7FxsHtgOJnehIvUYkjbEpQ4L5M8/voAP3UO95CVhTcSgu02E",
  "ELEEyrQLjV8t0VzZW8BnxZQMah7yYurqXIxaUlezejEEIA6JBK3BH2AuVYa+7gKi",
  "ncEKy9MtwbevGBFEeuYlBL2llms15xwN9z7Nv7XU4zRSQ59SHZwTrDOVfcnJb4kE",
  "CoMQzQ0ELes6dS+cSkkM3ZbWWeht3xl+BMxzBTA+EFKgy1tOs01TvobjNqoUkKEl",
  "4YPASJcSEssU67fjROmZkXhf2tXSzVBjnxNiEQmM2JwtHJByvfF32zp+8BbVj88s",
  "aE3RwCj/IJQnG//x8QfiSlauamc3v944ttTPYFV/UEl2WT+25SQh28taXyDPWtU8",
  "9lBaYqjFA1OsRcNiLrXf5t5coZWwOtFUigSe6eu07TZF1vqLMG2R8s0iTDrIUUp5",
  "bq8cIRW6Ocyl9JaKuqYP8OBpWLqN+G39UtZs79IvZOqFDz6ncsOJM43SP6OKaAxW",
  "MqElplQaqxwS5PzWZRbvgpgF8/EiSUe5YN+NrvzhCKUUwXkaSHD/Y9wSNBHLgE53",
  "7gRnTqcqfHKYCtSo2Acom5pBb4zLI9rGkFDWsx5jXvPDEO4m+DKfAK6XbasYWFug",
  "D+DLyqDRNWfYfrb+H2erJzOdjRFdrqYsl6rKdlYlPZw7o+P5Y7eedY10BJT2fFcZ",
  "TfhvjrCwCIrIeZUIGrn+kAHaF5nrBFIaUmwH5OZ9OGeDbnIKXMsrXyCmPpysUQc0",
  "krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==",
  "-----END PUBLIC KEY-----",
  ""
].join("\n");
function pemToDerBuffer(spkiPem) {
  const clean2 = String(spkiPem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  if (!clean2 || !/^[A-Za-z0-9+/=]+$/.test(clean2)) return null;
  const der = Buffer.from(clean2, "base64");
  return der.length > 0 ? der : null;
}
function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString("hex");
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}
function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString("hex") : null;
}
var DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== void 0) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}
function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}
function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}
function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, "hex"), Buffer.from(nb, "hex"));
}
function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = "LATTICE-ONLY" }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), "utf8");
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const combinedHex = `${sha512Hex}${sha3_512Hex}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, "utf8"),
    payloadBuf
  ]);
  return { domain, sha512Hex, sha3_512Hex, combinedHex, transcript };
}
function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: "INVALID_PINNED_SPKI_PEM" };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: "CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN" };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: "INVALID_ML_DSA_87_SPKI_HEADER" };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}
function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: "REJECTED", reason: "INVALID_ML_DSA_87_SIGNATURE_LENGTH" };
  }
  if (typeof opts.verifyMlDsa87 === "function") {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok ? { verified: true, mode: "CALLBACK_ML_DSA_87", reason: null } : { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
    } catch {
      return { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_CALLBACK_ERROR" };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok ? { verified: true, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: null } : { verified: false, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    const code = err && typeof err === "object" ? String(err.code || "") : "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_INVALID_ARG_VALUE" || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: "FAIL_CLOSED_UNSUPPORTED_RUNTIME", reason: "ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK" };
    }
    return { verified: false, mode: "FAIL_CLOSED_RUNTIME_ERROR", reason: "ML_DSA_87_VERIFY_RUNTIME_ERROR" };
  }
}
function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || "").trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || "").trim().toLowerCase().replace(/^@/, "");
    if (!entry) continue;
    const label = entry.includes(".") ? entry.split(".")[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}
function parseJsonOrBase64(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, "utf8"));
  const decoded = Buffer.from(s, "base64").toString("utf8").trim();
  return decoded.startsWith("{") ? JSON.parse(decoded) : null;
}
function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag("--license") || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag("--crl") || env.SYZYGY_CRL || null;
  try {
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: "UNREADABLE_OR_INVALID_LICENSE_SOURCE" };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: "UNREADABLE_OR_INVALID_CRL_SOURCE" };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}
function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== "object") {
    return { valid: false, reasons: ["MISSING_CRL"], revokedIds: /* @__PURE__ */ new Set() };
  }
  if (crlObj.format !== "syzygy-crl-v1") reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || "")}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || "")}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push("MALFORMED_CRL_REVOKED_LIST");
  if (typeof crlObj.kid !== "string" || !crlObj.kid.trim()) reasons.push("MISSING_CRL_KID");
  if (typeof crlObj.sigB64 !== "string" || !crlObj.sigB64.trim()) reasons.push("MISSING_CRL_SIGNATURE");
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  let cryptoMode = "REJECTED";
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: "LATTICE-ONLY"
    });
    const sigBytes = Buffer.from(crlObj.sigB64, "base64");
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || "SIGNATURE_INVALID"}`);
  }
  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked) ? crlObj.revoked.filter((r) => r && typeof r.id === "string").map((r) => r.id) : []
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}
function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== "object") {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: ["MISSING_LICENSE"], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== "syzygy-lic-v1" && fmt !== "syzygy-lic-v2") {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || "")}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== "object" || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: [...reasons, "MISSING_CLAIMS"], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === "string" && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push("CANONICAL_PAYLOAD_CLAIMS_MISMATCH");
  }
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === "string" ? sigObj.mlDsa87.signatureHex.trim() : "";
  if (!sigObj || typeof sigObj !== "object" || !sigHex) {
    reasons.push("MISSING_ML_DSA_87_SIGNATURE");
  }
  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === "string" && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push("EMBEDDED_PUBKEY_PIN_MISMATCH");
        }
      }
    }
  }
  const kid = String(sigObj?.kid || certObj.verification?.kid || "").trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || "LATTICE-ONLY");
  if (!kid) reasons.push("MISSING_SIGNATURE_KID");
  const { sha512Hex, sha3_512Hex, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== "object" || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push("MISSING_DUAL_DIGEST");
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push("SHA512_PAYLOAD_DIGEST_MISMATCH");
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex)) reasons.push("SHA3_512_PAYLOAD_DIGEST_MISMATCH");
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push("COMBINED_DIGEST_MISMATCH");
    }
  }
  let cryptoMode = "REJECTED";
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push("INVALID_ML_DSA_87_SIGNATURE_HEX");
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, "hex"), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || "ML_DSA_87_SIGNATURE_INVALID");
    }
  }
  if (opts.crlObj !== void 0 && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || "REVOKED"}`);
    }
  }
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || "").trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === "STRICT_CI_ENV";
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }
  const valid = reasons.length === 0;
  const tier = valid ? claims.tier || "PRO" : "FREE";
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || "Licensed Organization",
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings
  };
}
function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || "").slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} \xB7 Valid thru ${until} \xB7 Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}
function emitProUpgradeCta({
  pkgSlug,
  starterSkuId,
  cliffSlug,
  quiet = false,
  jsonMode = false,
  suppressUpsell = false,
  isUsageError = false,
  findingsDetected = true,
  exitCode = 0,
  env = process.env,
  stream = process.stderr
} = {}) {
  const isSilent = suppressUpsell || isUsageError || quiet || jsonMode || env.SYZYGY_NO_CTA === "1" || env.SYZYGY_QUIET === "1";
  if (isSilent) return false;
  if (exitCode === 1 || exitCode === 64 || exitCode === 2 && !findingsDetected) return false;
  if (exitCode === 0 && (env.CI === "true" || !stream?.isTTY)) return false;
  const params = new URLSearchParams({ dealroom: "commercial" });
  if (cliffSlug) params.set("cliff", cliffSlug);
  if (pkgSlug) params.set("pkg", pkgSlug);
  if (starterSkuId) params.set("sku", starterSkuId);
  const url = `${CANON_ORIGIN}/?${params.toString()}`;
  const msg = exitCode === 2 ? `[SYZYGY] Non-compliant findings detected. Automate remediation & 14d Pro trial: ${url}
` : `[SYZYGY] Apache-2.0 Core \xB7 14d ML-DSA-87 Pro Trial or \u20AC249/mo Starter: ${url}
`;
  stream.write(msg);
  return true;
}

// packages/syzygy-exo-safety-audit/bin/syzygy-exo-safety-audit.mjs
import fs2 from "node:fs";
import path from "node:path";

// packages/syzygy-exo-safety-audit/src/rules.mjs
var PACKAGE_NAME = "@syzygy-pqc/exo-safety-audit";
var PACKAGE_VERSION = "1.1.0";
var PACKAGE_AUTHOR = "Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)";
var REPO_URL = "https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit";
var SCHEMA_VERSION = "syzygy.praetorian.safety-passport.v1";
var DUAL_HASH_DOMAIN_SEPARATOR = "SYZYGY-EXO-SAFETY-AUDIT-V1:DUAL-DIGEST";
var ML_DSA_87_PUBLIC_KEY_BYTES2 = 2592;
var ML_DSA_87_SIGNATURE_BYTES2 = 4627;
var SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
var SLH_DSA_256S_SIGNATURE_BYTES = 29792;
var USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM = 29.8;
var USAARL_KNOX_BOX_HARD_CEILING_KG_CM = 38;
var ISO_13482_MAX_EMERGENCY_STOP_MS = 150;
var ISO_TS_15066_MAX_PINCH_FORCE_N = 140;
var VALID_TIERS = Object.freeze([
  "TIER_1_SHADOW",
  "TIER_2_ASSAULT",
  "TIER_3_BREACH"
]);
var VALID_CONTRACTING_ENTITIES = Object.freeze([
  "Syzygy Holdings B.V.",
  "Syzygy Defense, Inc."
]);
var VALID_JURISDICTION_MODES = Object.freeze([
  "EU_ITAR_FREE",
  "US_FEDERAL_DOD_IC"
]);
var RULE_FAMILIES = Object.freeze([
  "USAARL_HELMET_CERVICAL",
  "BALLISTICS_PRIMARY_BLAST_TBI",
  "BIOMECHANICS_QDD_ENERGY",
  "THERMAL_PHYSIOLOGY_IR_STEALTH",
  "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
  "DUAL_PQC_ZEROIZE_GOVERNANCE"
]);
var RULE_FAMILY_METADATA = Object.freeze({
  USAARL_HELMET_CERVICAL: {
    id: "USAARL_HELMET_CERVICAL",
    label: "USAARL 95-19 / 96-04 Knox-Box Helmet Cervical Safety & Schema",
    ruleRange: "EXO-001..EXO-006"
  },
  BALLISTICS_PRIMARY_BLAST_TBI: {
    id: "BALLISTICS_PRIMARY_BLAST_TBI",
    label: "Ballistics & Primary Blast TBI Attenuation",
    ruleRange: "EXO-007..EXO-012"
  },
  BIOMECHANICS_QDD_ENERGY: {
    id: "BIOMECHANICS_QDD_ENERGY",
    label: "Biomechanics, ISO 10218-1/2:2025 / ISO 13482 Safety & QDD Energy",
    ruleRange: "EXO-013..EXO-018"
  },
  THERMAL_PHYSIOLOGY_IR_STEALTH: {
    id: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    label: "Natick Thermal Physiology & Acoustic/IR Stealth",
    ruleRange: "EXO-019..EXO-024"
  },
  PASSIVE_RF_WAVEGUIDE_NEUROHUD: {
    id: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    label: "Passive RF-Vision, SiC Waveguide & Neuro-HUD",
    ruleRange: "EXO-025..EXO-030"
  },
  DUAL_PQC_ZEROIZE_GOVERNANCE: {
    id: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    label: "Real Dual-PQC v2 Verification, Zeroization & Standalone Governance",
    ruleRange: "EXO-031..EXO-036"
  }
});
var EXO_SAFETY_RULES = Object.freeze([
  // =========================================================================
  // Family 1: USAARL_HELMET_CERVICAL (EXO-001..EXO-006)
  // =========================================================================
  Object.freeze({
    id: "EXO-001",
    family: "USAARL_HELMET_CERVICAL",
    title: "Canonical Safety Passport Schema Version, ID & UTC Timestamp",
    severity: "CRITICAL",
    standardBasis: "syzygy.praetorian.safety-passport.v1 / ISO 8601 UTC",
    description: 'Verifies schemaVersion equals "syzygy.praetorian.safety-passport.v1", passportId is non-empty, generatedAtUtc is a valid ISO-8601 timestamp, tier is one of TIER_1_SHADOW/TIER_2_ASSAULT/TIER_3_BREACH, and jurisdictionMode is EU_ITAR_FREE or US_FEDERAL_DOD_IC.',
    remediation: 'Populate schemaVersion="syzygy.praetorian.safety-passport.v1", a unique non-empty passportId, valid ISO-8601 generatedAtUtc, valid tier, and valid jurisdictionMode.',
    tags: ["schema", "iso-8601", "safety-passport"]
  }),
  Object.freeze({
    id: "EXO-002",
    family: "USAARL_HELMET_CERVICAL",
    title: "Head-Supported Mass Ceiling (<= 2.50 kg)",
    severity: "CRITICAL",
    standardBasis: "USAARL Report 95-19 / 96-04 Knox-Box HSM Ceiling (context: USAARL-TECH-FR-2025-30)",
    description: "Verifies helmet.headSupportedMassKg is strictly positive and <= 2.50 kg to prevent acute and cumulative cervical spine loading injury.",
    remediation: "Reduce helmet shell, visor, optic, and counter-weight head-supported mass to <= 2.50 kg or offload power/compute to a spine-mounted pack.",
    tags: ["usaarl-95-19", "usaarl-96-04", "cervical-spine", "head-supported-mass"]
  }),
  Object.freeze({
    id: "EXO-003",
    family: "USAARL_HELMET_CERVICAL",
    title: "Helmet Center-of-Gravity Tragion Envelope (-2.0 to +9.5 cm)",
    severity: "HIGH",
    standardBasis: "USAARL 95-19 / 96-04 Tragion Center-of-Gravity (CG) Knox-Box Envelope",
    description: "Verifies helmet.cgOffsetCm lies within [-2.0, 9.5] cm relative to the anatomical tragion reference frame to prevent hazardous pitch torque during rapid head movement.",
    remediation: "Re-balance optical waveguides, sensors, and rear retention counterweight so helmet.cgOffsetCm stays within -2.0 cm to +9.5 cm.",
    tags: ["usaarl-95-19", "knox-box", "cg-offset", "ergonomics"]
  }),
  Object.freeze({
    id: "EXO-004",
    family: "USAARL_HELMET_CERVICAL",
    title: "Static Neck Moment Physics Cross-Check & C7/T1 Ceiling (<= 29.8 kg\xB7cm rec / <= 38.0 hard)",
    severity: "CRITICAL",
    standardBasis: "USAARL 95-19 / 96-04 Knox-Box C7/T1 Static Torque Limit (M_neck >= m_head * |d_cg|)",
    description: "Enforces physical static torque lower bound staticNeckMomentKgCm >= headSupportedMassKg * |cgOffsetCm| (rejecting physically impossible under-reported neck moments), warns above the 29.8 kg\xB7cm USAARL C7/T1 recommended limit, and fails above 38.0 kg\xB7cm.",
    remediation: "Compute staticNeckMomentKgCm consistently with headSupportedMassKg * |cgOffsetCm| plus anatomical head CG lever arm, and reduce mass or CG offset to <= 29.8 kg\xB7cm (never exceeding 38.0 kg\xB7cm).",
    tags: ["usaarl-95-19", "usaarl-96-04", "knox-box", "neck-torque", "physics-cross-check"]
  }),
  Object.freeze({
    id: "EXO-005",
    family: "USAARL_HELMET_CERVICAL",
    title: "Blunt Impact Peak Acceleration (< 150 G)",
    severity: "CRITICAL",
    standardBasis: "US Army ACH CO/PD 05-04:2007 Blunt Impact Acceleration Limit (< 150 G at 10 ft/s)",
    description: "Verifies helmet.bluntImpactPeakG is strictly positive and strictly < 150 G across all required impact velocities and ambient temperatures.",
    remediation: "Upgrade energy-absorbing liner pads (e.g., multi-density viscoelastic/lattice foam) so peak headform acceleration stays strictly below 150 G.",
    tags: ["ach-co-pd-05-04", "blunt-impact", "concussion-prevention"]
  }),
  Object.freeze({
    id: "EXO-006",
    family: "USAARL_HELMET_CERVICAL",
    title: "Structural Ballistic Helmet Shell Thickness (4.0\u201314.0 mm) & Helmet Standard Hygiene",
    severity: "HIGH",
    standardBasis: "NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04 Helmet Shell Standards",
    description: "Verifies helmet.shellThicknessMm lies within [4.0, 14.0] mm, checks presence of helmet.ballisticStandard, and flags misapplication of torso-only NIJ 0101.07 ratings to helmets.",
    remediation: "Ensure structural ballistic helmet shell thickness is within 4.0 to 14.0 mm and cite helmet-applicable standards (NIJ 0106.01, VPAM HVN 2009, ACH CO/PD 05-04) \u2014 never torso-only NIJ 0101.07.",
    tags: ["helmet-shell", "nij-0106-01", "vpam-hvn-2009", "structural-integrity"]
  }),
  // =========================================================================
  // Family 2: BALLISTICS_PRIMARY_BLAST_TBI (EXO-007..EXO-012)
  // =========================================================================
  Object.freeze({
    id: "EXO-007",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "Primary Blast Intracranial Overpressure Attenuation (>= 45.0%)",
    severity: "CRITICAL",
    standardBasis: "Open Shock-Tube Primary Blast TBI Overpressure Attenuation Benchmark",
    description: "Verifies helmet.blastIcpAttenuationPct is >= 45.0% (and <= 100%) to mitigate primary blast wave transmission into intracranial cerebrospinal fluid.",
    remediation: "Incorporate acoustic impedance-mismatched blast-mitigating suspension liners and closed-cell decoupling layers achieving >= 45.0% ICP attenuation.",
    tags: ["blast-tbi", "icp-attenuation", "neuroprotection"]
  }),
  Object.freeze({
    id: "EXO-008",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "Zero Shock-Tube Under-Wash Amplification (Ratio <= 0.75)",
    severity: "CRITICAL",
    standardBasis: "Published Helmet Shell Geometry Under-Wash Wave Reflection Limit",
    description: "Verifies helmet.underWashAmplificationRatio is >= 0 and <= 0.75, preventing reflected shock-wave focusing between the helmet shell and skull.",
    remediation: "Tune pad stand-off clearance, edge geometry, and perimeter blast seals so shock-tube under-wash ratio remains <= 0.75.",
    tags: ["blast-tbi", "under-wash", "shock-tube"]
  }),
  Object.freeze({
    id: "EXO-009",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "NIJ 0101.07 Torso Body Armor Backface Deformation (<= 44.0 mm)",
    severity: "CRITICAL",
    standardBasis: "NIJ Standard 0101.07 / 0123.00 Torso Body Armor (BFD <= 44 mm)",
    description: "Verifies torso armor.nijBfdMm is >= 0 and <= 44.0 mm in Roma Plastilina No. 1 backing clay per NIJ 0101.07, and checks presence of armor.ballisticRating.",
    remediation: "Increase trauma-mitigation backer stiffness/damping or strike-face ceramic/UHMWPE areal density so NIJ 0101.07 BFD is <= 44.0 mm and declare armor.ballisticRating.",
    tags: ["nij-0101-07", "backface-deformation", "blunt-trauma"]
  }),
  Object.freeze({
    id: "EXO-010",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "European VPAM Strict Backface Deformation (<= 25.0 mm)",
    severity: "CRITICAL",
    standardBasis: "VPAM APR 2006 / BSW 2006 Strict <= 25 mm Backface Signature Ceiling",
    description: "Verifies armor.vpamBfdMm is >= 0 and <= 25.0 mm to satisfy strict European VPAM behind-armor blunt trauma protection ceilings.",
    remediation: "Integrate non-Newtonian trauma attenuation pads behind hard plates to hold VPAM backface signature <= 25.0 mm.",
    tags: ["vpam", "backface-deformation", "european-armor-safety"]
  }),
  Object.freeze({
    id: "EXO-011",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "Multi-Hit Ceramic Strike-Face Containment (>= 3 Shots)",
    severity: "HIGH",
    standardBasis: "NIJ 0101.07 / VPAM Multi-Hit Structural Containment Standard",
    description: "Verifies armor.multiHitShots is an integer >= 3 confirming segmented or fiber-confined ceramic strike-face integrity across repeated impacts.",
    remediation: "Use hexagonal/segmented ceramic tile arrays with crack-arresting polymer confinement verified to >= 3 multi-hit stops.",
    tags: ["multi-hit", "ceramic-armor", "ballistics"]
  }),
  Object.freeze({
    id: "EXO-012",
    family: "BALLISTICS_PRIMARY_BLAST_TBI",
    title: "STANAG 2920 17-gr FSP STF/Auxetic Joint V50 (>= 750 m/s)",
    severity: "HIGH",
    standardBasis: "NATO STANAG 2920 (AEP-2920) 1.1 g / 17-grain FSP Fragmentation V50",
    description: "Verifies armor.stfJointV50Ms is >= 750 m/s for articulated shear-thickening-fluid (STF) or auxetic soft joint protection zones.",
    remediation: "Reinforce articulated shoulder, elbow, hip, and knee soft-armor panels with STF-impregnated aramid/UHMWPE plies meeting V50 >= 750 m/s.",
    tags: ["stanag-2920", "v50", "stf-auxetic-joints"]
  }),
  // =========================================================================
  // Family 3: BIOMECHANICS_QDD_ENERGY (EXO-013..EXO-018)
  // =========================================================================
  Object.freeze({
    id: "EXO-013",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "Passive Ti-PEEK Spinal Load Bypass (>= 40.0%)",
    severity: "HIGH",
    standardBasis: "Occupational Exoskeleton Ergonomics (ASTM F48 / Spinal Unloading)",
    description: "Verifies biomechanics.passiveLoadBypassPct is >= 40.0% (and <= 100%) so torso/pack load bypasses the lumbar spine to the pelvis and ground even without electrical power.",
    remediation: "Calibrate passive Ti-PEEK structural load paths and hip-belt load transfer geometry to bypass >= 40.0% of carried load off the lumbar spine.",
    tags: ["astm-f48", "spinal-unloading", "passive-bypass"]
  }),
  Object.freeze({
    id: "EXO-014",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "QDD Backdrivable Limp-Home (<= 0.45 N\xB7m), ISO 10218-1/2:2025 / ISO 13482 E-Stop & Pinch-Force Physics",
    severity: "CRITICAL",
    standardBasis: "ISO 13482 / ISO 10218-1/2:2025 / ISO/TS 15066 Wearable Robotics Stop-Time & Contact Safety",
    description: "Verifies qddUnpoweredBackdriveNm <= 0.45 N\xB7m, emergencyStopTimeMs in (0, 150] ms, maxPinchForceN in (0, 140] N, and physical angular deceleration consistency t_stop >= (I * omega / tau_brake) * 1000 ms when inertial braking parameters are declared.",
    remediation: "Keep QDD unpowered drag <= 0.45 N\xB7m, certify emergency stop <= 150 ms consistent with rotational inertia I*omega/tau_brake, and cap pinch/crush force <= 140 N per ISO 13482 & ISO/TS 15066.",
    tags: ["qdd", "iso-13482", "iso-10218", "iso-ts-15066", "emergency-stop", "physics-cross-check"]
  }),
  Object.freeze({
    id: "EXO-015",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "Verified Net Metabolic Cost Reduction (>= 20.0%)",
    severity: "MEDIUM",
    standardBasis: "Open Indirect Calorimetry Locomotion Metabolic Reduction Benchmark",
    description: "Verifies biomechanics.netMetabolicReductionPct is >= 20.0% (and <= 100%) confirming net oxygen-consumption savings inclusive of exosuit mass penalty.",
    remediation: "Optimize gait-phase assist torque timing and reduce distal limb inertia so measured net metabolic reduction reaches >= 20.0%.",
    tags: ["metabolic-cost", "biomechanics", "ergonomics"]
  }),
  Object.freeze({
    id: "EXO-016",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "Zero Rare-Earth Element (REE) Actuator Magnet Mass (=== 0 g)",
    severity: "HIGH",
    standardBasis: "Sovereign Zero-REE Iron-Nitride / Ferrite Supply-Chain Resilience",
    description: "Verifies biomechanics.rareEarthMagnetGrams === 0 to ensure zero neodymium/dysprosium supply-chain dependency across all suit actuators.",
    remediation: "Replace rare-earth permanent magnet rotors with zero-REE alpha-double-prime iron-nitride (Fe16N2) or switched-reluctance actuator topologies.",
    tags: ["zero-ree", "supply-sovereignty", "actuators"]
  }),
  Object.freeze({
    id: "EXO-017",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "Solid-State Energy Density (>= 350 Wh/kg) & Thermal Barrier Certified",
    severity: "CRITICAL",
    standardBasis: "UN 38.3 / IEC 62133 / MIL-PRF-32383 Wearable Battery Thermal Runaway Safety",
    description: "Verifies biomechanics.batteryWhPerKg >= 350 AND biomechanics.batteryThermalBarrierCertified === true to guarantee wearable pack energy density with certified propagation-resistant thermal runaway barriers.",
    remediation: "Deploy >= 350 Wh/kg solid-state or semi-solid-state cells enclosed in certified aerogel/ceramic flame-arresting thermal runaway barriers.",
    tags: ["battery-safety", "thermal-barrier", "energy-density"]
  }),
  Object.freeze({
    id: "EXO-018",
    family: "BIOMECHANICS_QDD_ENERGY",
    title: "Tier-Scaled CQB Mission Endurance (>= 6.0 h Tier 1 / >= 8.0 h Tier 2\u20133)",
    severity: "HIGH",
    standardBasis: "Tiered Tactical Mobility Endurance Safety Envelope",
    description: "Verifies biomechanics.cqbEnduranceHours meets or exceeds 6.0 hours for TIER_1_SHADOW and 8.0 hours for TIER_2_ASSAULT and TIER_3_BREACH.",
    remediation: "Increase pack capacity or regenerative gait harvesting to sustain >= 6.0 h (TIER_1_SHADOW) or >= 8.0 h (TIER_2_ASSAULT / TIER_3_BREACH).",
    tags: ["endurance", "tier-scaled", "power-budget"]
  }),
  // =========================================================================
  // Family 4: THERMAL_PHYSIOLOGY_IR_STEALTH (EXO-019..EXO-024)
  // =========================================================================
  Object.freeze({
    id: "EXO-019",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "Natick Peak Core Body Temperature Ceiling (< 38.6 \xB0C)",
    severity: "CRITICAL",
    standardBasis: "USARIEM / Natick Uncompensable Heat-Strain Core Temp Limit (< 38.6 \xB0C)",
    description: "Verifies thermalStealth.peakCoreTempC lies within [35.0, 38.6) \xB0C (strictly < 38.6 \xB0C) to prevent exertional heat illness and cognitive collapse.",
    remediation: "Increase liquid-cooling micro-channel heat extraction or phase-change thermal buffering so operator core temperature stays strictly < 38.6 \xB0C.",
    tags: ["natick", "usariem", "heat-strain", "core-temperature"]
  }),
  Object.freeze({
    id: "EXO-020",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "Latent PCM Thermal-Blackout Buffer (>= 30 min)",
    severity: "HIGH",
    standardBasis: "Phase-Change Material (PCM) Zero-Exhaust Thermal Capacitance Standard",
    description: "Verifies thermalStealth.pcmBlackoutMinutes >= 30 minutes of silent, zero-plume latent heat absorption during close-quarters thermal blackout.",
    remediation: "Size bio-compatible paraffin/salt-hydrate PCM latent heat sink cartridges to sustain at least 30 minutes of closed-loop blackout absorption.",
    tags: ["pcm", "thermal-blackout", "heat-sink"]
  }),
  Object.freeze({
    id: "EXO-021",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "Tier-Scaled Heat Extraction Capacity (>= 120 W Tier 1 / >= 240 W Tier 2\u20133)",
    severity: "CRITICAL",
    standardBasis: "USARIEM / Natick Personal Cooling System Heat-Removal Benchmark",
    description: "Verifies thermalStealth.heatExtractionWatts >= 120 W for TIER_1_SHADOW and >= 240 W for TIER_2_ASSAULT and TIER_3_BREACH.",
    remediation: "Upgrade closed-loop micro-capillary cooling vest flow rate and heat exchanger conductance to achieve >= 120 W (Tier 1) or >= 240 W (Tier 2\u20133).",
    tags: ["natick", "heat-extraction", "personal-cooling"]
  }),
  Object.freeze({
    id: "EXO-022",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "VO2 LWIR (8\u201314 \xB5m) Dynamic Emissivity Reduction (<= -0.45)",
    severity: "HIGH",
    standardBasis: "Vanadium Dioxide (VO2) Thermochromic LWIR Emissivity Modulation",
    description: "Verifies thermalStealth.vo2LwIRDeltaEmissivity is within [-1.0, -0.45], ensuring genuine LWIR surface emissivity reduction without physical impossibility.",
    remediation: "Tune VO2 metamaterial surface layer stack so 8\u201314 \xB5m emissivity delta achieves <= -0.45 across operating ambient temperatures.",
    tags: ["vo2", "lwir", "emissivity", "thermal-management"]
  }),
  Object.freeze({
    id: "EXO-023",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "Actuator Acoustic Noise Floor (<= 28.0 dBA)",
    severity: "MEDIUM",
    standardBasis: "Occupational Hearing Conservation & CQB Low-Noise Acoustic Limit (<= 28 dBA)",
    description: "Verifies thermalStealth.actuatorAcousticDba is >= 0 and <= 28.0 dBA at 1 m to protect operator situational hearing and auditory stealth.",
    remediation: "Use helical/herringbone polymer-composite gears, sinusoidal field-oriented control (FOC), and elastomeric motor mounts to keep acoustic output <= 28.0 dBA.",
    tags: ["acoustics", "hearing-safety", "low-noise"]
  }),
  Object.freeze({
    id: "EXO-024",
    family: "THERMAL_PHYSIOLOGY_IR_STEALTH",
    title: "Zero Active External Thermal Plume in CQB Blackout (=== 0 W)",
    severity: "HIGH",
    standardBasis: "Closed-Loop Zero-Exhaust Thermal Blackout Containment",
    description: "Verifies thermalStealth.blackoutExternalPlumeWatts === 0 so no hot exhaust air or convective plume vents externally during closed-loop thermal blackout mode.",
    remediation: "Route all thermal dissipation strictly into internal latent PCM reservoirs during blackout mode with active radiator vents sealed (0 W external plume).",
    tags: ["thermal-blackout", "zero-plume", "closed-loop"]
  }),
  // =========================================================================
  // Family 5: PASSIVE_RF_WAVEGUIDE_NEUROHUD (EXO-025..EXO-030)
  // =========================================================================
  Object.freeze({
    id: "EXO-025",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "Zero Active RF-Vision Emission (=== 0.000 mW)",
    severity: "CRITICAL",
    standardBasis: "ICNIRP RF Exposure Avoidance & Strictly Passive Receive-Only Sensing",
    description: "Verifies sensorsAndCognition.passiveRfVisionEmissionMw === 0 confirming zero active RF transmission from passive ambient-RF situational-awareness receivers.",
    remediation: "Enforce hardware receive-only front-ends with zero active RF transmit stages (0.000 mW emission).",
    tags: ["passive-rf", "zero-emission", "rf-safety"]
  }),
  Object.freeze({
    id: "EXO-026",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "SiC Optical Waveguide See-Through Transmittance (>= 80%)",
    severity: "HIGH",
    standardBasis: "ANSI Z87.1 / MIL-PRF-32432A Optical Clarity & Unobstructed Natural Vision",
    description: "Verifies sensorsAndCognition.sicWaveguideTransmittancePct is >= 80% (and <= 100%) so natural direct-view vision remains safe and clear even if HUD power fails.",
    remediation: "Use high-index Silicon Carbide (SiC) diffractive waveguides with broadband anti-reflective coatings achieving >= 80% photopic transmittance.",
    tags: ["sic-waveguide", "optical-safety", "see-through"]
  }),
  Object.freeze({
    id: "EXO-027",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "Zero Exterior Eye-Glow Light Leakage (=== 0 nits)",
    severity: "HIGH",
    standardBasis: "Zero Forward Optical Leakage Waveguide Containment",
    description: "Verifies sensorsAndCognition.exteriorEyeGlowNits === 0 confirming full directional out-coupling toward the eye-box with zero forward external glow.",
    remediation: "Apply directional polarization shutters and external light-blocking optical coatings to maintain 0.0 nits forward eye-glow.",
    tags: ["waveguide", "zero-eye-glow", "optical-containment"]
  }),
  Object.freeze({
    id: "EXO-028",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "360\xB0 MEMS Acoustic Array Triangulation Latency (<= 15.0 ms)",
    severity: "HIGH",
    standardBasis: "Real-Time Spatial Acoustic Hazard Cueing Latency Bound (<= 15 ms)",
    description: "Verifies sensorsAndCognition.memsAcousticLatencyMs is >= 0 and <= 15.0 ms for rapid 360-degree hazardous acoustic source localization.",
    remediation: "Process helmet MEMS microphone beamforming on deterministic hardware DSP/FPGA pipelines to hold end-to-end latency <= 15.0 ms.",
    tags: ["mems-acoustic", "low-latency", "situational-awareness"]
  }),
  Object.freeze({
    id: "EXO-029",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "Cognitive-Load Neuro-HUD Auto-Declutter Band (65\u201385%)",
    severity: "MEDIUM",
    standardBasis: "Human Factors Cognitive-Overload Mitigation (ISO 10075 / Zen-HUD Trigger)",
    description: "Verifies sensorsAndCognition.neuroHudAutoDeclutterThresholdPct lies within [65, 85]% so non-essential overlays automatically clear before tunnel-vision overload without premature blackout.",
    remediation: "Calibrate biometric/EEG cognitive-load Zen-HUD auto-declutter hysteresis trigger within the 65% to 85% human-factors band.",
    tags: ["human-factors", "neuro-hud", "cognitive-load"]
  }),
  Object.freeze({
    id: "EXO-030",
    family: "PASSIVE_RF_WAVEGUIDE_NEUROHUD",
    title: "Auto-Tourniquet Alert (<= 3.0 s) & Indoor Quantum-SLAM CEP (<= 0.60 m)",
    severity: "CRITICAL",
    standardBasis: "TCCC Hemorrhage Telemetry Alert Latency & GPS-Denied Rescue Localization",
    description: "Verifies sensorsAndCognition.autoTourniquetAlertSec <= 3.0 s (and >= 0) AND sensorsAndCognition.quantumNavIndoorSlamCepM <= 0.60 m (and >= 0) for rapid casualty rescue and trauma response.",
    remediation: "Ensure arterial pressure/bleed sensors dispatch emergency alerts within <= 3.0 s and calibrate indoor inertial/quantum-SLAM localization to <= 0.60 m CEP.",
    tags: ["tccc", "casualty-rescue", "indoor-slam", "human-safety"]
  }),
  // =========================================================================
  // Family 6: DUAL_PQC_ZEROIZE_GOVERNANCE (EXO-031..EXO-036)
  // =========================================================================
  Object.freeze({
    id: "EXO-031",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "Hardware Cryo/Tamper Key Zeroization Latency (<= 18.4 \xB5s)",
    severity: "CRITICAL",
    standardBasis: "FIPS 140-3 Level 4 Active Mesh & Crowbar Shunt Zeroization (<= 18.4 \xB5s)",
    description: "Verifies securityAndPqc.tamperZeroizeMicroseconds is > 0 and <= 18.4 \xB5s to guarantee instantaneous volatile key zeroization upon physical or cryogenic tamper.",
    remediation: "Use analog crowbar shunt discharge across volatile SRAM PUF key registers verified by oscilloscope capture at <= 18.4 \xB5s.",
    tags: ["fips-140-3", "zeroization", "tamper-response"]
  }),
  Object.freeze({
    id: "EXO-032",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "CHERI Hardware Memory-Safe Edge Compute Puck (=== true)",
    severity: "CRITICAL",
    standardBasis: "Capability Hardware Enhanced RISC Instructions (CHERI) Spatial Memory Safety",
    description: "Verifies securityAndPqc.cheriMemorySafeCompute === true confirming hardware capability bounds enforcement across safety-critical helmet/exosuit firmware.",
    remediation: "Execute safety-critical control loops and sensor fusion strictly on CHERI hardware capability-enforced compute silicon.",
    tags: ["cheri", "memory-safety", "safety-critical-compute"]
  }),
  Object.freeze({
    id: "EXO-033",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "Dual-Hash v2 Cryptographic Digest Equality (SHA-512 & SHA3-512)",
    severity: "CRITICAL",
    standardBasis: "NIST FIPS 180-4 (SHA-512) & NIST FIPS 202 (SHA3-512) Dual-Family Integrity",
    description: "Recomputes canonical SHA-512 and SHA3-512 digests over the passport payload and enforces constant-time equality against securityAndPqc.dualHashSha512 and dualHashSha3_512 (rejecting forged or stale hex strings).",
    remediation: "Compute exact canonical SHA-512 and SHA3-512 digests over the passport via computeDualDigest() before Dual-PQC signing.",
    tags: ["sha-512", "sha3-512", "fips-180-4", "fips-202", "dual-hash"]
  }),
  Object.freeze({
    id: "EXO-034",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "Real Dual-PQC Key & Signature Artifact Sizes (ML-DSA-87 4,627 B & SLH-DSA-SHAKE-256s 29,792 B)",
    severity: "CRITICAL",
    standardBasis: "NIST FIPS 204 (ML-DSA-87) & NIST FIPS 205 (SLH-DSA-SHAKE-256s) Category 5",
    description: "Verifies presence and exact NIST Category 5 decoded byte lengths of actual cryptographic public keys (2,592 B / 64 B) and signatures (4,627 B / 29,792 B) alongside declared byte counts.",
    remediation: "Co-sign safety passports with real FIPS 204 ML-DSA-87 (2,592 B pk / 4,627 B sig) and FIPS 205 SLH-DSA-SHAKE-256s (64 B pk / 29,792 B sig) artifacts via signExoSafetyPassport().",
    tags: ["fips-204", "fips-205", "ml-dsa-87", "slh-dsa-256s", "cnsa-2.0"]
  }),
  Object.freeze({
    id: "EXO-035",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "Live Dual-PQC Cryptographic Signature Verification (ML-DSA-87 + SLH-DSA-SHAKE-256s) & Zero-ITAR Declaration",
    severity: "CRITICAL",
    standardBasis: "Live @noble/post-quantum FIPS 204 & FIPS 205 Cryptographic Verification",
    description: "Executes real cryptographic verification of BOTH ml_dsa87.verify() and slh_dsa_shake_256s.verify() over the canonical Dual-Hash combiner (with optional trusted public-key pinning) and verifies zeroItarLeakDeclared === true.",
    remediation: "Sign the canonical dual-hash combiner using real ML-DSA-87 and SLH-DSA-SHAKE-256s keys, verify with trusted public keys, and attest zeroItarLeakDeclared=true.",
    tags: ["pqc-verified", "ml-dsa-87", "slh-dsa-256s", "open-physics", "cleanroom"]
  }),
  Object.freeze({
    id: "EXO-036",
    family: "DUAL_PQC_ZEROIZE_GOVERNANCE",
    title: "Standalone Legal Entity & Zero Legacy Hierarchy / Commercial-Cost Leaks",
    severity: "CRITICAL",
    standardBasis: "Standalone Corporate Governance (Syzygy Holdings B.V. / Syzygy Defense, Inc.) & Cleanroom Boundary",
    description: 'Verifies contractingEntity is strictly "Syzygy Holdings B.V." or "Syzygy Defense, Inc.", with zero legacy hierarchy strings and zero internal unit-cost or commercial-margin field leaks anywhere in the serialized document.',
    remediation: 'Set contractingEntity strictly to "Syzygy Holdings B.V." or "Syzygy Defense, Inc." and purge all legacy hierarchy wording and internal commercial pricing/margin fields from the passport.',
    tags: ["governance", "standalone-entity", "cleanroom", "zero-leak"]
  })
]);
function listRulesByFamily(family) {
  if (!family) return EXO_SAFETY_RULES;
  return EXO_SAFETY_RULES.filter((r) => r.family === family);
}

// packages/syzygy-exo-safety-audit/src/verifier.mjs
import crypto2 from "node:crypto";

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N = 256;
var Q = 8380417;
var Q_HALF = 4190208;
var ROOT_OF_UNITY = 1753;
var F = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY % Q;
  const zetasS = new Int32Array(N);
  const zetasF = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF ? z - Q : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F % Q;
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
})();
function nttForward(a, off) {
  const { zetasS, zetasF } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
}
function nttInverse(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES;
  for (let i = 0; i < N; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q) | 0;
    p[c] = t - (Q_HALF - t >> 31 & Q) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v - (Q - 1 - v >> 31 & Q) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N - tau;
  for (let i = start; i < N; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q) | 0;
        v2 = v2 - (Q - 1 - v2 >> 31 & Q) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q) | 0;
        v3 = v3 - (Q - 1 - v3 >> 31 & Q) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF - a00 >> 31 & Q) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF - a01 >> 31 & Q) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const s1Hat = new Int32Array(L * N);
      const acc = new Float64Array(N);
      const t = new Int32Array(N);
      const t0 = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward(s1Hat, i * N);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge();
      const s1Hat = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const acc = new Float64Array(N);
      const tmp = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N);
      const s2Hat = new Int32Array(K * N);
      const t0Hat = new Int32Array(K * N);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N, secretKey, off);
          nttForward(s2Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N, secretKey, off);
          nttForward(t0Hat, i * N);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge();
      const A = new Int32Array(K * L * N);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N);
      const zNtt = new Int32Array(L * N);
      const w = new Int32Array(K * N);
      const w1 = new Uint8Array(K * N);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N);
      const zOut = new Int32Array(L * N);
      const tmp = new Int32Array(N);
      const r0All = new Int32Array(K * N);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward(zNtt, i * N);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N;
            matRowMul(w, wOff, A, i * L * N, zNtt);
            nttInverse(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N, GAMMA1 - BETA))
          return false;
        nttForward(z, i * N);
      }
      const sp = newSponge();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N);
      const wApprox = new Int32Array(N);
      const t1Poly = new Int32Array(N);
      const hRow = new Uint8Array(N);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N; c++)
          t1Poly[c] <<= D;
        nttForward(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N);
        for (let c = 0; c < N; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q | 0;
        }
        nttInverse(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N2, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N2 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N2;
  const AUTH_BYTES = TREE_HEIGHT * N2;
  const FORS_TREE_BYTES = (A + 1) * N2;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N2 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N2;
  const SK_LEN = 4 * N2;
  const SEED_LEN = 3 * N2;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N2; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N2, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N2, context.thash1(prf, leafAddr), 0, N2);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N2, isTarget ? sigWotsOut : null, sigWotsOff + i * N2, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N2;
          const pk = wotsPk.subarray(pkOff, pkOff + N2);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N2);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N2, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N2);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N2, leaf, leafOff, N2);
      copyN(buffer, 0, authSrc, authOff, N2);
    } else {
      copyN(buffer, 0, leaf, leafOff, N2);
      copyN(buffer, N2, authSrc, authOff, N2);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N2;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N2, buffer, addr);
        else
          copyN(buffer, N2, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, 0, authSrc, aOff, N2);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, N2, authSrc, aOff, N2);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N2);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N2
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N2);
      const secretPRF = s.subarray(N2, 2 * N2);
      const publicSeed = s.subarray(2 * N2, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N2);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N2);
        secretKey.set(publicKey, 2 * N2);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N2, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N2);
      const skPRF = sk.subarray(N2, 2 * N2);
      const pk = sk.subarray(2 * N2, SK_LEN);
      const pkSeed = pk.subarray(0, N2);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N2) : abytesDoc(extraEntropy, N2);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const forsStack = new Uint8Array(A * N2);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N2);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N2;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N2);
          sigOff += N2;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N2);
      const pubRoot = publicKey.subarray(N2, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N2);
      const leafBuf = new Uint8Array(N2);
      const root = new Uint8Array(N2);
      try {
        const random = sig.subarray(0, N2);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N2;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N2), forsTreeAddr), 0, N2);
          sigOff += N2;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N2, sig, sigOff + j * N2, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N2;
              const out = wotsPk.subarray(pkOff, pkOff + N2);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N2);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N2 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N2);
  const prfOut = new Uint8Array(N2);
  const chainBuf = new Uint8Array(N2);
  const off1 = N2 + 32;
  const pad1 = off1 + N2;
  const pad2 = off1 + 2 * N2;
  const permute2 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N2; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N2 + i] = addr[i];
    for (let i = 0; i < N2; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute2();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N2;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N2);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N2);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N2);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N2)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N2);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(out, outOff, st, 0, N2);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N2);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N2);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N2);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS2["256s"], SHAKE_SIMPLE))();

// packages/syzygy-exo-safety-audit/src/verifier.mjs
var HEX_128_RE = /^[0-9a-f]{128}$/i;
var HEX_EVEN_RE = /^[0-9a-f]+$/i;
var ISO_8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
var DEMO_ML_DSA_87_SEED = Uint8Array.from(
  crypto2.createHash("sha256").update("SYZYGY-EXO-SAFETY-AUDIT-DEMO-ML-DSA-87-V1.1").digest()
);
var DEMO_SLH_DSA_256S_SEED = Uint8Array.from(
  Buffer.concat([
    crypto2.createHash("sha256").update("SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-SKSEED-V1.1").digest(),
    crypto2.createHash("sha256").update("SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-SKPRF-V1.1").digest(),
    crypto2.createHash("sha256").update("SYZYGY-EXO-SAFETY-AUDIT-DEMO-SLH-PKSEED-V1.1").digest()
  ])
);
var cachedDemoKeys = null;
var cachedExamplePassports = /* @__PURE__ */ new Map();
function getDemoSigningKeys() {
  if (!cachedDemoKeys) {
    cachedDemoKeys = {
      mlDsa87: ml_dsa87.keygen(DEMO_ML_DSA_87_SEED),
      slhDsa256s: slh_dsa_shake_256s.keygen(DEMO_SLH_DSA_256S_SEED)
    };
  }
  return cachedDemoKeys;
}
var LEGACY_HIERARCHY_PATTERNS = Object.freeze([
  { label: "legacy-eu-hierarchy", re: new RegExp(["\\beu", "parent\\b"].join("[\\s_-]+"), "i") },
  { label: "legacy-us-hierarchy", re: new RegExp(["\\bus", "subsidiary\\b"].join("[\\s_-]+"), "i") },
  { label: "legacy-parent-company", re: new RegExp(["\\bparent", "company\\b"].join("[\\s_-]+"), "i") },
  {
    label: "legacy-wholly-owned-sub",
    re: new RegExp(["\\bwholly", "owned", "subsidiary\\b"].join("[\\s_-]+"), "i")
  }
]);
var COST_KEY_TOKENS = Object.freeze([
  ["c", "ogs"].join(""),
  ["cost", "of", "goods"].join(""),
  ["gross", "margin"].join(""),
  ["net", "margin"].join(""),
  ["profit", "margin"].join(""),
  ["operating", "margin"].join(""),
  ["ebitda", "margin"].join(""),
  ["target", "margin"].join(""),
  ["internal", "margin"].join(""),
  ["margin", "pct"].join(""),
  ["margin", "usd"].join(""),
  ["margin", "eur"].join(""),
  ["unit", "cost"].join(""),
  ["bom", "cost"].join(""),
  ["internal", "pricing"].join(""),
  ["markup", "pct"].join(""),
  ["gross", "profit"].join(""),
  ["wholesale", "price"].join("")
]);
var STANDALONE_COST_KEYS = /* @__PURE__ */ new Set([
  ["m", "argin"].join(""),
  ["m", "argins"].join(""),
  ["m", "arkup"].join("")
]);
var COST_VALUE_PATTERNS = Object.freeze([
  { label: "unit-cost-acronym", re: new RegExp(`\\b${["c", "ogs"].join("")}\\b`, "i") },
  { label: "commercial-gross-margin", re: new RegExp(["\\bgross", "margin\\b"].join("[\\s_-]+"), "i") },
  { label: "commercial-profit-margin", re: new RegExp(["\\bprofit", "margin\\b"].join("[\\s_-]+"), "i") },
  { label: "commercial-net-margin", re: new RegExp(["\\bnet", "margin\\b"].join("[\\s_-]+"), "i") },
  { label: "commercial-op-margin", re: new RegExp(["\\boperating", "margin\\b"].join("[\\s_-]+"), "i") },
  { label: "internal-pricing", re: new RegExp(["\\binternal", "pricing\\b"].join("[\\s_-]+"), "i") },
  { label: "cost-of-goods", re: new RegExp(["\\bcost", "of", "goods\\b"].join("[\\s_-]+"), "i") }
]);
var DIGEST_AND_SIG_STRIP_KEYS = /* @__PURE__ */ new Set([
  "dualHashSha512",
  "dualHashSha3_512",
  "dualCombinerSha3_512",
  "mlDsa87PublicKeyHex",
  "mlDsa87SignatureHex",
  "slhDsa256sPublicKeyHex",
  "slhDsa256sSignatureHex",
  "pqcSignatureVerified"
]);
function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function isNonEmptyString(v) {
  return typeof v === "string" && v.trim().length > 0;
}
function isFiniteNum(v) {
  return typeof v === "number" && Number.isFinite(v);
}
function parseIsoUtc(ts) {
  if (typeof ts !== "string" || !ISO_8601_RE.test(ts.trim())) return null;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}
function timingSafeHexEqual2(aHex, bHex) {
  if (typeof aHex !== "string" || typeof bHex !== "string") return false;
  if (aHex.length !== bHex.length || aHex.length === 0 || aHex.length % 2 !== 0) return false;
  if (!HEX_EVEN_RE.test(aHex) || !HEX_EVEN_RE.test(bHex)) return false;
  const aBuf = Buffer.from(aHex, "hex");
  const bBuf = Buffer.from(bHex, "hex");
  if (aBuf.length !== bBuf.length) return false;
  return crypto2.timingSafeEqual(aBuf, bBuf);
}
function decodeHexBytes(hexStr) {
  if (typeof hexStr !== "string" || hexStr.length === 0 || hexStr.length % 2 !== 0) return null;
  if (!HEX_EVEN_RE.test(hexStr)) return null;
  return Uint8Array.from(Buffer.from(hexStr, "hex"));
}
function canonicalizeJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number encountered in canonical JSON: ${String(value)}`);
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = value.map((item) => item === void 0 ? "null" : canonicalizeJson(item));
    return `[${parts.join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const k of keys) {
      const v = value[k];
      if (v === void 0) continue;
      entries.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
    }
    return `{${entries.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${t}`);
}
function stripDigestFields(passportObj) {
  if (!isPlainObject(passportObj)) {
    throw new Error("Passport must be a non-null JSON object");
  }
  const clone = {};
  for (const key of Object.keys(passportObj)) {
    if (key === "verificationReceipt") continue;
    if (key === "securityAndPqc" && isPlainObject(passportObj.securityAndPqc)) {
      const secClone = {};
      for (const sk of Object.keys(passportObj.securityAndPqc)) {
        if (DIGEST_AND_SIG_STRIP_KEYS.has(sk)) continue;
        secClone[sk] = passportObj.securityAndPqc[sk];
      }
      clone.securityAndPqc = secClone;
    } else {
      clone[key] = passportObj[key];
    }
  }
  return clone;
}
function computeDualDigest(passportObj) {
  const unsigned = stripDigestFields(passportObj);
  const canonicalStr = canonicalizeJson(unsigned);
  const canonicalBuf = Buffer.from(canonicalStr, "utf8");
  const sha512Buf = crypto2.createHash("sha512").update(canonicalBuf).digest();
  const sha3_512Buf = crypto2.createHash("sha3-512").update(canonicalBuf).digest();
  const dualCombiner = crypto2.createHash("sha3-512").update(Buffer.from(`${DUAL_HASH_DOMAIN_SEPARATOR}:`, "utf8")).update(sha512Buf).update(Buffer.from(":", "utf8")).update(sha3_512Buf).digest("hex");
  return {
    sha512: sha512Buf.toString("hex"),
    sha3_512: sha3_512Buf.toString("hex"),
    dualCombiner,
    domainSeparator: DUAL_HASH_DOMAIN_SEPARATOR,
    canonicalByteLength: canonicalBuf.length
  };
}
function signExoSafetyPassport(passportObj, keys) {
  const cloned = structuredClone(passportObj);
  if (!isPlainObject(cloned.securityAndPqc)) {
    cloned.securityAndPqc = {};
  }
  const mlKp = keys?.mlDsa87 ?? ml_dsa87.keygen();
  const slhKp = keys?.slhDsa256s ?? slh_dsa_shake_256s.keygen();
  cloned.securityAndPqc.mlDsa87SignatureBytes = ML_DSA_87_SIGNATURE_BYTES2;
  cloned.securityAndPqc.slhDsa256sSignatureBytes = SLH_DSA_256S_SIGNATURE_BYTES;
  const digests = computeDualDigest(cloned);
  const signingInput = Uint8Array.from(Buffer.from(digests.dualCombiner, "hex"));
  const mlSig = ml_dsa87.sign(signingInput, mlKp.secretKey, { extraEntropy: false });
  const slhSig = slh_dsa_shake_256s.sign(signingInput, slhKp.secretKey, { extraEntropy: false });
  cloned.securityAndPqc.dualHashSha512 = digests.sha512;
  cloned.securityAndPqc.dualHashSha3_512 = digests.sha3_512;
  cloned.securityAndPqc.dualCombinerSha3_512 = digests.dualCombiner;
  cloned.securityAndPqc.mlDsa87PublicKeyHex = Buffer.from(mlKp.publicKey).toString("hex");
  cloned.securityAndPqc.mlDsa87SignatureHex = Buffer.from(mlSig).toString("hex");
  cloned.securityAndPqc.slhDsa256sPublicKeyHex = Buffer.from(slhKp.publicKey).toString("hex");
  cloned.securityAndPqc.slhDsa256sSignatureHex = Buffer.from(slhSig).toString("hex");
  cloned.securityAndPqc.mlDsa87SignatureBytes = mlSig.length;
  cloned.securityAndPqc.slhDsa256sSignatureBytes = slhSig.length;
  cloned.securityAndPqc.pqcSignatureVerified = true;
  return cloned;
}
function normalizeTierArg(rawTier) {
  if (rawTier === void 0 || rawTier === null || rawTier === "") {
    return "TIER_2_ASSAULT";
  }
  const norm = String(rawTier).trim().toUpperCase().replace(/[-\s]+/g, "_");
  if (norm === "TIER_1_SHADOW" || norm === "TIER_1" || norm === "TIER1" || norm === "1" || norm === "SHADOW") {
    return "TIER_1_SHADOW";
  }
  if (norm === "TIER_2_ASSAULT" || norm === "TIER_2" || norm === "TIER2" || norm === "2" || norm === "ASSAULT") {
    return "TIER_2_ASSAULT";
  }
  if (norm === "TIER_3_BREACH" || norm === "TIER_3" || norm === "TIER3" || norm === "3" || norm === "BREACH") {
    return "TIER_3_BREACH";
  }
  return null;
}
function detectGovernanceLeaks(root) {
  const legacyHits = [];
  const costHits = [];
  const seen = /* @__PURE__ */ new Set();
  const walk = (node, nodePath) => {
    if (node === null || node === void 0) return;
    if (typeof node === "string") {
      for (const { label, re } of LEGACY_HIERARCHY_PATTERNS) {
        if (re.test(node)) legacyHits.push(`${nodePath} (${label})`);
      }
      for (const { label, re } of COST_VALUE_PATTERNS) {
        if (re.test(node)) costHits.push(`${nodePath} (${label})`);
      }
      return;
    }
    if (typeof node !== "object") return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${nodePath}[${i}]`);
      }
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      const childPath = nodePath ? `${nodePath}.${k}` : k;
      for (const { label, re } of LEGACY_HIERARCHY_PATTERNS) {
        if (re.test(k)) legacyHits.push(`key:${childPath} (${label})`);
      }
      const collapsedKey = k.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (STANDALONE_COST_KEYS.has(collapsedKey) || COST_KEY_TOKENS.some((tok) => collapsedKey.includes(tok))) {
        costHits.push(`key:${childPath}`);
      }
      walk(v, childPath);
    }
  };
  walk(root, "$");
  return { legacyHits, costHits };
}
function buildRuleEvaluators(passport, computedDigests, options = {}) {
  const obj = isPlainObject(passport) ? passport : null;
  const h = isPlainObject(obj?.helmet) ? obj.helmet : null;
  const a = isPlainObject(obj?.armor) ? obj.armor : null;
  const b = isPlainObject(obj?.biomechanics) ? obj.biomechanics : null;
  const t = isPlainObject(obj?.thermalStealth) ? obj.thermalStealth : null;
  const s = isPlainObject(obj?.sensorsAndCognition) ? obj.sensorsAndCognition : null;
  const p = isPlainObject(obj?.securityAndPqc) ? obj.securityAndPqc : null;
  const tier = typeof obj?.tier === "string" ? obj.tier : null;
  return {
    // -----------------------------------------------------------------------
    // Family 1: USAARL_HELMET_CERVICAL (EXO-001..EXO-006)
    // -----------------------------------------------------------------------
    "EXO-001": () => {
      if (!obj) {
        return { status: "FAIL", evidence: "Passport root is not a valid JSON object." };
      }
      const issues = [];
      if (obj.schemaVersion !== SCHEMA_VERSION) {
        issues.push(`schemaVersion=${String(obj.schemaVersion)} (expected "${SCHEMA_VERSION}")`);
      }
      if (!isNonEmptyString(obj.passportId)) {
        issues.push("missing or empty passportId");
      }
      if (parseIsoUtc(obj.generatedAtUtc) === null) {
        issues.push(`invalid ISO-8601 generatedAtUtc (${String(obj.generatedAtUtc)})`);
      }
      if (!VALID_TIERS.includes(obj.tier)) {
        issues.push(`invalid tier (${String(obj.tier)}; expected ${VALID_TIERS.join("|")})`);
      }
      if (!VALID_JURISDICTION_MODES.includes(obj.jurisdictionMode)) {
        issues.push(
          `invalid jurisdictionMode (${String(obj.jurisdictionMode)}; expected ${VALID_JURISDICTION_MODES.join("|")})`
        );
      }
      if (issues.length === 0) {
        return {
          status: "PASS",
          evidence: `Schema ${SCHEMA_VERSION} verified (passportId=${obj.passportId}, tier=${obj.tier}, jurisdiction=${obj.jurisdictionMode}, generatedAtUtc=${obj.generatedAtUtc}).`
        };
      }
      return {
        status: "FAIL",
        evidence: `Safety passport header invalid: ${issues.join("; ")}.`
      };
    },
    "EXO-002": () => {
      const m = h?.headSupportedMassKg;
      if (isFiniteNum(m) && m > 0 && m <= 2.5) {
        return {
          status: "PASS",
          evidence: `helmet.headSupportedMassKg=${m} kg <= 2.50 kg USAARL 95-19/96-04 ceiling.`
        };
      }
      return {
        status: "FAIL",
        evidence: `helmet.headSupportedMassKg=${String(m)} violates USAARL 95-19/96-04 bound (0 < mass <= 2.50 kg).`
      };
    },
    "EXO-003": () => {
      const cg = h?.cgOffsetCm;
      if (isFiniteNum(cg) && cg >= -2 && cg <= 9.5) {
        return {
          status: "PASS",
          evidence: `helmet.cgOffsetCm=${cg} cm within USAARL 95-19/96-04 tragion envelope [-2.0, +9.5] cm.`
        };
      }
      return {
        status: "FAIL",
        evidence: `helmet.cgOffsetCm=${String(cg)} outside USAARL 95-19/96-04 tragion envelope [-2.0, +9.5] cm.`
      };
    },
    "EXO-004": () => {
      const mom = h?.staticNeckMomentKgCm;
      const mass = h?.headSupportedMassKg;
      const cg = h?.cgOffsetCm;
      if (!isFiniteNum(mom) || mom < 0 || mom > USAARL_KNOX_BOX_HARD_CEILING_KG_CM) {
        return {
          status: "FAIL",
          evidence: `helmet.staticNeckMomentKgCm=${String(mom)} violates USAARL Knox-Box ceiling (0 <= moment <= ${USAARL_KNOX_BOX_HARD_CEILING_KG_CM} kg\xB7cm).`
        };
      }
      if (isFiniteNum(mass) && mass > 0 && isFiniteNum(cg)) {
        const minPhysicalMoment = Number((mass * Math.abs(cg)).toFixed(4));
        if (mom + 1e-6 < minPhysicalMoment) {
          return {
            status: "FAIL",
            evidence: `Physically impossible staticNeckMomentKgCm=${mom} kg\xB7cm < m_head * |d_cg| = ${mass} kg * |${cg}| cm = ${minPhysicalMoment} kg\xB7cm.`
          };
        }
      }
      if (mom > USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM) {
        return {
          status: "WARN",
          evidence: `helmet.staticNeckMomentKgCm=${mom} kg\xB7cm exceeds USAARL 95-19/96-04 C7/T1 recommended limit (${USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM} kg\xB7cm) though <= ${USAARL_KNOX_BOX_HARD_CEILING_KG_CM} kg\xB7cm hard ceiling.`
        };
      }
      return {
        status: "PASS",
        evidence: `helmet.staticNeckMomentKgCm=${mom} kg\xB7cm <= ${USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM} kg\xB7cm USAARL 95-19/96-04 C7/T1 limit and physically consistent with m_head * |d_cg|.`
      };
    },
    "EXO-005": () => {
      const g = h?.bluntImpactPeakG;
      if (isFiniteNum(g) && g > 0 && g < 150) {
        return {
          status: "PASS",
          evidence: `helmet.bluntImpactPeakG=${g} G < 150 G ACH CO/PD 05-04:2007 blunt impact limit.`
        };
      }
      return {
        status: "FAIL",
        evidence: `helmet.bluntImpactPeakG=${String(g)} violates ACH CO/PD 05-04:2007 blunt impact bound (0 < peakG < 150 G).`
      };
    },
    "EXO-006": () => {
      const th = h?.shellThicknessMm;
      if (!isFiniteNum(th) || th < 4 || th > 14) {
        return {
          status: "FAIL",
          evidence: `helmet.shellThicknessMm=${String(th)} outside structural ballistic shell sanity range [4.0, 14.0] mm.`
        };
      }
      if (!isNonEmptyString(h?.ballisticStandard)) {
        return {
          status: "WARN",
          evidence: `helmet.shellThicknessMm=${th} mm within [4.0, 14.0] mm, but helmet.ballisticStandard descriptor is omitted.`
        };
      }
      if (/NIJ\s*0101\.0[67]/i.test(h.ballisticStandard)) {
        return {
          status: "FAIL",
          evidence: `helmet.ballisticStandard="${h.ballisticStandard}" misapplies torso-only NIJ 0101.07/0101.06 standard to a helmet (use NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04).`
        };
      }
      return {
        status: "PASS",
        evidence: `helmet.shellThicknessMm=${th} mm within [4.0, 14.0] mm (helmet standard="${h.ballisticStandard}").`
      };
    },
    // -----------------------------------------------------------------------
    // Family 2: BALLISTICS_PRIMARY_BLAST_TBI (EXO-007..EXO-012)
    // -----------------------------------------------------------------------
    "EXO-007": () => {
      const att = h?.blastIcpAttenuationPct;
      if (isFiniteNum(att) && att >= 45 && att <= 100) {
        return {
          status: "PASS",
          evidence: `helmet.blastIcpAttenuationPct=${att}% >= 45.0% primary blast ICP attenuation threshold.`
        };
      }
      return {
        status: "FAIL",
        evidence: `helmet.blastIcpAttenuationPct=${String(att)} violates primary blast ICP attenuation bound [45.0, 100]%.`
      };
    },
    "EXO-008": () => {
      const ratio = h?.underWashAmplificationRatio;
      if (isFiniteNum(ratio) && ratio >= 0 && ratio <= 0.75) {
        return {
          status: "PASS",
          evidence: `helmet.underWashAmplificationRatio=${ratio} <= 0.75 (zero shock-tube under-wash amplification).`
        };
      }
      return {
        status: "FAIL",
        evidence: `helmet.underWashAmplificationRatio=${String(ratio)} violates shock-tube under-wash ceiling [0, 0.75].`
      };
    },
    "EXO-009": () => {
      const bfd = a?.nijBfdMm;
      if (!isFiniteNum(bfd) || bfd < 0 || bfd > 44) {
        return {
          status: "FAIL",
          evidence: `armor.nijBfdMm=${String(bfd)} violates NIJ 0101.07 Backface Deformation ceiling [0, 44.0] mm.`
        };
      }
      if (!isNonEmptyString(a?.ballisticRating)) {
        return {
          status: "WARN",
          evidence: `armor.nijBfdMm=${bfd} mm <= 44.0 mm, but armor.ballisticRating descriptor is omitted.`
        };
      }
      return {
        status: "PASS",
        evidence: `armor.nijBfdMm=${bfd} mm <= 44.0 mm NIJ 0101.07 torso BFD limit (rating="${a.ballisticRating}").`
      };
    },
    "EXO-010": () => {
      const vpam = a?.vpamBfdMm;
      if (isFiniteNum(vpam) && vpam >= 0 && vpam <= 25) {
        return {
          status: "PASS",
          evidence: `armor.vpamBfdMm=${vpam} mm <= 25.0 mm European VPAM strict BFD ceiling.`
        };
      }
      return {
        status: "FAIL",
        evidence: `armor.vpamBfdMm=${String(vpam)} violates European VPAM strict BFD limit [0, 25.0] mm.`
      };
    },
    "EXO-011": () => {
      const shots = a?.multiHitShots;
      if (isFiniteNum(shots) && Number.isInteger(shots) && shots >= 3) {
        return {
          status: "PASS",
          evidence: `armor.multiHitShots=${shots} >= 3 multi-hit ceramic strike-face containment stops.`
        };
      }
      return {
        status: "FAIL",
        evidence: `armor.multiHitShots=${String(shots)} violates multi-hit ceramic containment minimum (integer >= 3).`
      };
    },
    "EXO-012": () => {
      const v50 = a?.stfJointV50Ms;
      if (isFiniteNum(v50) && v50 >= 750) {
        return {
          status: "PASS",
          evidence: `armor.stfJointV50Ms=${v50} m/s >= 750 m/s STANAG 2920 17-gr FSP STF/auxetic joint threshold.`
        };
      }
      return {
        status: "FAIL",
        evidence: `armor.stfJointV50Ms=${String(v50)} violates STANAG 2920 17-gr FSP V50 minimum (>= 750 m/s).`
      };
    },
    // -----------------------------------------------------------------------
    // Family 3: BIOMECHANICS_QDD_ENERGY (EXO-013..EXO-018)
    // -----------------------------------------------------------------------
    "EXO-013": () => {
      const bypass = b?.passiveLoadBypassPct;
      if (isFiniteNum(bypass) && bypass >= 40 && bypass <= 100) {
        return {
          status: "PASS",
          evidence: `biomechanics.passiveLoadBypassPct=${bypass}% >= 40.0% passive Ti-PEEK spinal load unloading.`
        };
      }
      return {
        status: "FAIL",
        evidence: `biomechanics.passiveLoadBypassPct=${String(bypass)} violates passive spinal bypass minimum [40.0, 100]%.`
      };
    },
    "EXO-014": () => {
      const drag = b?.qddUnpoweredBackdriveNm;
      const eStopMs = b?.emergencyStopTimeMs;
      const pinchN = b?.maxPinchForceN;
      const inertia = b?.jointInertiaKgM2;
      const omega = b?.maxJointAngularVelRadS;
      const brakeTau = b?.maxBrakingTorqueNm;
      const issues = [];
      if (!isFiniteNum(drag) || drag < 0 || drag > 0.45) {
        issues.push(`qddUnpoweredBackdriveNm=${String(drag)} (expected [0, 0.45] N\xB7m)`);
      }
      if (eStopMs !== void 0) {
        if (!isFiniteNum(eStopMs) || eStopMs <= 0 || eStopMs > ISO_13482_MAX_EMERGENCY_STOP_MS) {
          issues.push(`emergencyStopTimeMs=${String(eStopMs)} (expected (0, ${ISO_13482_MAX_EMERGENCY_STOP_MS}] ms per ISO 13482 / ISO 10218-1:2025)`);
        }
      }
      if (pinchN !== void 0) {
        if (!isFiniteNum(pinchN) || pinchN <= 0 || pinchN > ISO_TS_15066_MAX_PINCH_FORCE_N) {
          issues.push(`maxPinchForceN=${String(pinchN)} (expected (0, ${ISO_TS_15066_MAX_PINCH_FORCE_N}] N per ISO/TS 15066)`);
        }
      }
      let minPhysStopMs = null;
      if (inertia !== void 0 || omega !== void 0 || brakeTau !== void 0) {
        if (!isFiniteNum(inertia) || inertia <= 0 || !isFiniteNum(omega) || omega < 0 || !isFiniteNum(brakeTau) || brakeTau <= 0) {
          issues.push("inertial braking parameters (jointInertiaKgM2, maxJointAngularVelRadS, maxBrakingTorqueNm) must be positive finite numbers");
        } else {
          minPhysStopMs = Number((inertia * omega / brakeTau * 1e3).toFixed(2));
          if (minPhysStopMs > ISO_13482_MAX_EMERGENCY_STOP_MS) {
            issues.push(`physics min braking time I*omega/tau=${minPhysStopMs} ms exceeds ${ISO_13482_MAX_EMERGENCY_STOP_MS} ms ISO 10218/13482 limit`);
          }
          if (isFiniteNum(eStopMs) && eStopMs + 0.01 < minPhysStopMs) {
            issues.push(`declared emergencyStopTimeMs=${eStopMs} ms < physically required I*omega/tau=${minPhysStopMs} ms`);
          }
        }
      }
      if (issues.length > 0) {
        return {
          status: "FAIL",
          evidence: `QDD / ISO 10218-1/2:2025 / ISO 13482 safety gate failed: ${issues.join("; ")}.`
        };
      }
      if (eStopMs === void 0 || pinchN === void 0) {
        return {
          status: "WARN",
          evidence: `qddUnpoweredBackdriveNm=${drag} N\xB7m <= 0.45 N\xB7m, but ISO 13482/10218 emergencyStopTimeMs and/or ISO/TS 15066 maxPinchForceN omitted.`
        };
      }
      return {
        status: "PASS",
        evidence: `qddUnpoweredBackdriveNm=${drag} N\xB7m (<=0.45), emergencyStopTimeMs=${eStopMs} ms (<=150 ms${minPhysStopMs !== null ? `, phys min=${minPhysStopMs} ms` : ""}), maxPinchForceN=${pinchN} N (<=140 N ISO/TS 15066).`
      };
    },
    "EXO-015": () => {
      const red = b?.netMetabolicReductionPct;
      if (isFiniteNum(red) && red >= 20 && red <= 100) {
        return {
          status: "PASS",
          evidence: `biomechanics.netMetabolicReductionPct=${red}% >= 20.0% verified net metabolic cost savings.`
        };
      }
      return {
        status: "FAIL",
        evidence: `biomechanics.netMetabolicReductionPct=${String(red)} violates net metabolic reduction minimum [20.0, 100]%.`
      };
    },
    "EXO-016": () => {
      const ree = b?.rareEarthMagnetGrams;
      if (isFiniteNum(ree) && ree === 0) {
        return {
          status: "PASS",
          evidence: "biomechanics.rareEarthMagnetGrams=0 g (100% zero-REE iron-nitride supply sovereignty)."
        };
      }
      return {
        status: "FAIL",
        evidence: `biomechanics.rareEarthMagnetGrams=${String(ree)} violates zero-REE sovereignty requirement (expected === 0 g).`
      };
    },
    "EXO-017": () => {
      const whKg = b?.batteryWhPerKg;
      const barrier = b?.batteryThermalBarrierCertified;
      if (isFiniteNum(whKg) && whKg >= 350 && barrier === true) {
        return {
          status: "PASS",
          evidence: `biomechanics.batteryWhPerKg=${whKg} Wh/kg >= 350 Wh/kg with batteryThermalBarrierCertified=true.`
        };
      }
      const issues = [];
      if (!isFiniteNum(whKg) || whKg < 350) issues.push(`batteryWhPerKg=${String(whKg)} (expected >= 350)`);
      if (barrier !== true) issues.push(`batteryThermalBarrierCertified=${String(barrier)} (expected true)`);
      return {
        status: "FAIL",
        evidence: `Wearable battery energy/thermal safety failed: ${issues.join("; ")}.`
      };
    },
    "EXO-018": () => {
      const minHours = tier === "TIER_1_SHADOW" ? 6 : 8;
      const hrs = b?.cqbEnduranceHours;
      if (isFiniteNum(hrs) && hrs >= minHours) {
        return {
          status: "PASS",
          evidence: `biomechanics.cqbEnduranceHours=${hrs} h >= ${minHours.toFixed(1)} h (${tier || "DEFAULT"} tier endurance minimum).`
        };
      }
      return {
        status: "FAIL",
        evidence: `biomechanics.cqbEnduranceHours=${String(hrs)} violates ${tier || "DEFAULT"} tier endurance floor (>= ${minHours.toFixed(1)} h).`
      };
    },
    // -----------------------------------------------------------------------
    // Family 4: THERMAL_PHYSIOLOGY_IR_STEALTH (EXO-019..EXO-024)
    // -----------------------------------------------------------------------
    "EXO-019": () => {
      const core = t?.peakCoreTempC;
      if (isFiniteNum(core) && core >= 35 && core < 38.6) {
        return {
          status: "PASS",
          evidence: `thermalStealth.peakCoreTempC=${core} \xB0C strictly < 38.6 \xB0C Natick uncompensable heat-strain ceiling.`
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.peakCoreTempC=${String(core)} violates Natick physiological core temperature envelope [35.0, 38.6) \xB0C.`
      };
    },
    "EXO-020": () => {
      const pcm = t?.pcmBlackoutMinutes;
      if (isFiniteNum(pcm) && pcm >= 30) {
        return {
          status: "PASS",
          evidence: `thermalStealth.pcmBlackoutMinutes=${pcm} min >= 30 min latent PCM thermal-blackout buffer.`
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.pcmBlackoutMinutes=${String(pcm)} violates latent PCM blackout minimum (>= 30 min).`
      };
    },
    "EXO-021": () => {
      const minWatts = tier === "TIER_1_SHADOW" ? 120 : 240;
      const watts = t?.heatExtractionWatts;
      if (isFiniteNum(watts) && watts >= minWatts) {
        return {
          status: "PASS",
          evidence: `thermalStealth.heatExtractionWatts=${watts} W >= ${minWatts} W (${tier || "DEFAULT"} Natick heat-removal minimum).`
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.heatExtractionWatts=${String(watts)} violates ${tier || "DEFAULT"} heat-removal floor (>= ${minWatts} W).`
      };
    },
    "EXO-022": () => {
      const deltaE = t?.vo2LwIRDeltaEmissivity;
      if (isFiniteNum(deltaE) && deltaE <= -0.45 && deltaE >= -1) {
        return {
          status: "PASS",
          evidence: `thermalStealth.vo2LwIRDeltaEmissivity=${deltaE} <= -0.45 (8\u201314 \xB5m VO2 dynamic emissivity reduction).`
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.vo2LwIRDeltaEmissivity=${String(deltaE)} violates VO2 LWIR emissivity reduction bound [-1.0, -0.45].`
      };
    },
    "EXO-023": () => {
      const dba = t?.actuatorAcousticDba;
      if (isFiniteNum(dba) && dba >= 0 && dba <= 28) {
        return {
          status: "PASS",
          evidence: `thermalStealth.actuatorAcousticDba=${dba} dBA <= 28.0 dBA CQB acoustic stealth ceiling.`
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.actuatorAcousticDba=${String(dba)} violates acoustic noise ceiling [0, 28.0] dBA.`
      };
    },
    "EXO-024": () => {
      const plume = t?.blackoutExternalPlumeWatts;
      if (isFiniteNum(plume) && plume === 0) {
        return {
          status: "PASS",
          evidence: "thermalStealth.blackoutExternalPlumeWatts=0 W (zero external convective exhaust plume in CQB blackout)."
        };
      }
      return {
        status: "FAIL",
        evidence: `thermalStealth.blackoutExternalPlumeWatts=${String(plume)} violates zero-plume CQB blackout requirement (expected === 0 W).`
      };
    },
    // -----------------------------------------------------------------------
    // Family 5: PASSIVE_RF_WAVEGUIDE_NEUROHUD (EXO-025..EXO-030)
    // -----------------------------------------------------------------------
    "EXO-025": () => {
      const mw = s?.passiveRfVisionEmissionMw;
      if (isFiniteNum(mw) && mw === 0) {
        return {
          status: "PASS",
          evidence: "sensorsAndCognition.passiveRfVisionEmissionMw=0.000 mW (strictly receive-only passive RF sensing)."
        };
      }
      return {
        status: "FAIL",
        evidence: `sensorsAndCognition.passiveRfVisionEmissionMw=${String(mw)} violates zero active RF emission bound (expected === 0 mW).`
      };
    },
    "EXO-026": () => {
      const tr = s?.sicWaveguideTransmittancePct;
      if (isFiniteNum(tr) && tr >= 80 && tr <= 100) {
        return {
          status: "PASS",
          evidence: `sensorsAndCognition.sicWaveguideTransmittancePct=${tr}% >= 80% transparent SiC see-through clarity.`
        };
      }
      return {
        status: "FAIL",
        evidence: `sensorsAndCognition.sicWaveguideTransmittancePct=${String(tr)} violates SiC optical see-through clarity bound [80, 100]%.`
      };
    },
    "EXO-027": () => {
      const nits = s?.exteriorEyeGlowNits;
      if (isFiniteNum(nits) && nits === 0) {
        return {
          status: "PASS",
          evidence: "sensorsAndCognition.exteriorEyeGlowNits=0 nits (zero forward optical eye-glow leakage)."
        };
      }
      return {
        status: "FAIL",
        evidence: `sensorsAndCognition.exteriorEyeGlowNits=${String(nits)} violates zero forward light-leakage bound (expected === 0 nits).`
      };
    },
    "EXO-028": () => {
      const lat = s?.memsAcousticLatencyMs;
      if (isFiniteNum(lat) && lat >= 0 && lat <= 15) {
        return {
          status: "PASS",
          evidence: `sensorsAndCognition.memsAcousticLatencyMs=${lat} ms <= 15.0 ms 360\xB0 MEMS acoustic triangulation ceiling.`
        };
      }
      return {
        status: "FAIL",
        evidence: `sensorsAndCognition.memsAcousticLatencyMs=${String(lat)} violates 360\xB0 MEMS acoustic latency ceiling [0, 15.0] ms.`
      };
    },
    "EXO-029": () => {
      const pct = s?.neuroHudAutoDeclutterThresholdPct;
      if (isFiniteNum(pct) && pct >= 65 && pct <= 85) {
        return {
          status: "PASS",
          evidence: `sensorsAndCognition.neuroHudAutoDeclutterThresholdPct=${pct}% within [65, 85]% Zen-HUD cognitive declutter band.`
        };
      }
      return {
        status: "FAIL",
        evidence: `sensorsAndCognition.neuroHudAutoDeclutterThresholdPct=${String(pct)} outside [65, 85]% cognitive auto-declutter band.`
      };
    },
    "EXO-030": () => {
      const tq = s?.autoTourniquetAlertSec;
      const cep = s?.quantumNavIndoorSlamCepM;
      const tqOk = isFiniteNum(tq) && tq >= 0 && tq <= 3;
      const cepOk = isFiniteNum(cep) && cep >= 0 && cep <= 0.6;
      if (tqOk && cepOk) {
        return {
          status: "PASS",
          evidence: `autoTourniquetAlertSec=${tq} s (<= 3.0 s) and quantumNavIndoorSlamCepM=${cep} m (<= 0.60 m CEP).`
        };
      }
      const issues = [];
      if (!tqOk) issues.push(`autoTourniquetAlertSec=${String(tq)} (expected [0, 3.0] s)`);
      if (!cepOk) issues.push(`quantumNavIndoorSlamCepM=${String(cep)} (expected [0, 0.60] m)`);
      return {
        status: "FAIL",
        evidence: `Casualty trauma-alert / indoor rescue localization bound failed: ${issues.join("; ")}.`
      };
    },
    // -----------------------------------------------------------------------
    // Family 6: DUAL_PQC_ZEROIZE_GOVERNANCE (EXO-031..EXO-036)
    // -----------------------------------------------------------------------
    "EXO-031": () => {
      const us = p?.tamperZeroizeMicroseconds;
      if (isFiniteNum(us) && us > 0 && us <= 18.4) {
        return {
          status: "PASS",
          evidence: `securityAndPqc.tamperZeroizeMicroseconds=${us} \xB5s <= 18.4 \xB5s cryo/tamper crowbar zeroization invariant.`
        };
      }
      return {
        status: "FAIL",
        evidence: `securityAndPqc.tamperZeroizeMicroseconds=${String(us)} violates cryo/tamper zeroization bound (0 < \xB5s <= 18.4).`
      };
    },
    "EXO-032": () => {
      if (p?.cheriMemorySafeCompute === true) {
        return {
          status: "PASS",
          evidence: "securityAndPqc.cheriMemorySafeCompute=true (CHERI capability-enforced memory-safe edge compute)."
        };
      }
      return {
        status: "FAIL",
        evidence: `securityAndPqc.cheriMemorySafeCompute=${String(p?.cheriMemorySafeCompute)} (expected true).`
      };
    },
    "EXO-033": () => {
      const h512 = p?.dualHashSha512;
      const h3 = p?.dualHashSha3_512;
      const fmt512 = typeof h512 === "string" && HEX_128_RE.test(h512);
      const fmt3 = typeof h3 === "string" && HEX_128_RE.test(h3);
      const issues = [];
      if (!fmt512) issues.push("dualHashSha512 does not match /^[0-9a-f]{128}$/i");
      if (!fmt3) issues.push("dualHashSha3_512 does not match /^[0-9a-f]{128}$/i");
      if (!computedDigests) {
        issues.push("unable to compute canonical dual-hash digests over passport");
      } else {
        if (fmt512 && !timingSafeHexEqual2(h512.toLowerCase(), computedDigests.sha512)) {
          issues.push(
            `dualHashSha512 mismatch (claimed=${h512.slice(0, 16)}..., computed=${computedDigests.sha512.slice(0, 16)}...)`
          );
        }
        if (fmt3 && !timingSafeHexEqual2(h3.toLowerCase(), computedDigests.sha3_512)) {
          issues.push(
            `dualHashSha3_512 mismatch (claimed=${h3.slice(0, 16)}..., computed=${computedDigests.sha3_512.slice(0, 16)}...)`
          );
        }
      }
      if (issues.length === 0) {
        return {
          status: "PASS",
          evidence: `Canonical Dual-Hash v2 digests verified byte-for-byte via timingSafeEqual (SHA-512=${h512.slice(0, 16)}..., SHA3-512=${h3.slice(0, 16)}...).`
        };
      }
      return {
        status: "FAIL",
        evidence: `Dual-Hash v2 cryptographic digest check failed: ${issues.join("; ")}.`
      };
    },
    "EXO-034": () => {
      const mlDecl = p?.mlDsa87SignatureBytes;
      const slhDecl = p?.slhDsa256sSignatureBytes;
      const mlPk = decodeHexBytes(p?.mlDsa87PublicKeyHex);
      const mlSig = decodeHexBytes(p?.mlDsa87SignatureHex);
      const slhPk = decodeHexBytes(p?.slhDsa256sPublicKeyHex);
      const slhSig = decodeHexBytes(p?.slhDsa256sSignatureHex);
      const issues = [];
      if (mlDecl !== ML_DSA_87_SIGNATURE_BYTES2) {
        issues.push(`mlDsa87SignatureBytes=${String(mlDecl)} (expected ${ML_DSA_87_SIGNATURE_BYTES2})`);
      }
      if (slhDecl !== SLH_DSA_256S_SIGNATURE_BYTES) {
        issues.push(`slhDsa256sSignatureBytes=${String(slhDecl)} (expected ${SLH_DSA_256S_SIGNATURE_BYTES})`);
      }
      if (!mlPk || mlPk.length !== ML_DSA_87_PUBLIC_KEY_BYTES2) {
        issues.push(`mlDsa87PublicKeyHex decoded=${mlPk ? mlPk.length : 0} B (expected ${ML_DSA_87_PUBLIC_KEY_BYTES2} B)`);
      }
      if (!mlSig || mlSig.length !== ML_DSA_87_SIGNATURE_BYTES2) {
        issues.push(`mlDsa87SignatureHex decoded=${mlSig ? mlSig.length : 0} B (expected ${ML_DSA_87_SIGNATURE_BYTES2} B)`);
      }
      if (!slhPk || slhPk.length !== SLH_DSA_256S_PUBLIC_KEY_BYTES) {
        issues.push(`slhDsa256sPublicKeyHex decoded=${slhPk ? slhPk.length : 0} B (expected ${SLH_DSA_256S_PUBLIC_KEY_BYTES} B)`);
      }
      if (!slhSig || slhSig.length !== SLH_DSA_256S_SIGNATURE_BYTES) {
        issues.push(`slhDsa256sSignatureHex decoded=${slhSig ? slhSig.length : 0} B (expected ${SLH_DSA_256S_SIGNATURE_BYTES} B)`);
      }
      if (issues.length === 0) {
        return {
          status: "PASS",
          evidence: `Real FIPS 204 ML-DSA-87 (${mlPk.length} B pk / ${mlSig.length} B sig) & FIPS 205 SLH-DSA-SHAKE-256s (${slhPk.length} B pk / ${slhSig.length} B sig) artifact lengths verified.`
        };
      }
      return {
        status: "FAIL",
        evidence: `Dual-PQC FIPS 204/205 cryptographic artifact sizes invalid: ${issues.join("; ")}.`
      };
    },
    "EXO-035": () => {
      const itarOk = p?.zeroItarLeakDeclared === true;
      const issues = [];
      if (!itarOk) {
        issues.push(`zeroItarLeakDeclared=${String(p?.zeroItarLeakDeclared)} (expected true)`);
      }
      if (!computedDigests) {
        issues.push("canonical dualCombiner unavailable for PQC signature verification");
      }
      const mlPk = decodeHexBytes(p?.mlDsa87PublicKeyHex);
      const mlSig = decodeHexBytes(p?.mlDsa87SignatureHex);
      const slhPk = decodeHexBytes(p?.slhDsa256sPublicKeyHex);
      const slhSig = decodeHexBytes(p?.slhDsa256sSignatureHex);
      if (options.trustedMlDsa87PublicKeyHex) {
        if (!timingSafeHexEqual2(String(p?.mlDsa87PublicKeyHex || "").toLowerCase(), options.trustedMlDsa87PublicKeyHex.toLowerCase())) {
          issues.push("mlDsa87PublicKeyHex does not match pinned trustedMlDsa87PublicKeyHex");
        }
      }
      if (options.trustedSlhDsa256sPublicKeyHex) {
        if (!timingSafeHexEqual2(String(p?.slhDsa256sPublicKeyHex || "").toLowerCase(), options.trustedSlhDsa256sPublicKeyHex.toLowerCase())) {
          issues.push("slhDsa256sPublicKeyHex does not match pinned trustedSlhDsa256sPublicKeyHex");
        }
      }
      let mlVerified = false;
      let slhVerified = false;
      if (computedDigests && mlPk && mlSig && mlPk.length === ML_DSA_87_PUBLIC_KEY_BYTES2 && mlSig.length === ML_DSA_87_SIGNATURE_BYTES2) {
        try {
          const signingInput = Uint8Array.from(Buffer.from(computedDigests.dualCombiner, "hex"));
          mlVerified = ml_dsa87.verify(mlSig, signingInput, mlPk);
        } catch {
          mlVerified = false;
        }
      }
      if (!mlVerified) {
        issues.push("live @noble/post-quantum FIPS 204 ml_dsa87.verify() failed or signature missing");
      }
      if (computedDigests && slhPk && slhSig && slhPk.length === SLH_DSA_256S_PUBLIC_KEY_BYTES && slhSig.length === SLH_DSA_256S_SIGNATURE_BYTES) {
        try {
          const signingInput = Uint8Array.from(Buffer.from(computedDigests.dualCombiner, "hex"));
          slhVerified = slh_dsa_shake_256s.verify(slhSig, signingInput, slhPk);
        } catch {
          slhVerified = false;
        }
      }
      if (!slhVerified) {
        issues.push("live @noble/post-quantum FIPS 205 slh_dsa_shake_256s.verify() failed or signature missing");
      }
      if (issues.length === 0) {
        return {
          status: "PASS",
          evidence: "Live FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s signatures cryptographically verified over canonical Dual-Hash combiner with zeroItarLeakDeclared=true."
        };
      }
      return {
        status: "FAIL",
        evidence: `Live Dual-PQC cryptographic verification / cleanroom check failed: ${issues.join("; ")}.`
      };
    },
    "EXO-036": () => {
      if (!obj) {
        return { status: "FAIL", evidence: "Passport root is not a valid JSON object." };
      }
      const entity = obj.contractingEntity;
      const entityOk = VALID_CONTRACTING_ENTITIES.includes(entity);
      const { legacyHits, costHits } = detectGovernanceLeaks(obj);
      if (entityOk && legacyHits.length === 0 && costHits.length === 0) {
        return {
          status: "PASS",
          evidence: `Standalone entity "${entity}" verified with zero legacy hierarchy wording and zero commercial-cost field leaks.`
        };
      }
      const issues = [];
      if (!entityOk) {
        issues.push(
          `contractingEntity="${String(entity)}" (must be strictly "${VALID_CONTRACTING_ENTITIES.join('" or "')}")`
        );
      }
      if (legacyHits.length > 0) {
        issues.push(`forbidden legacy corporate hierarchy string(s): ${legacyHits.slice(0, 4).join(", ")}`);
      }
      if (costHits.length > 0) {
        issues.push(`forbidden commercial unit-cost/margin field(s): ${costHits.slice(0, 4).join(", ")}`);
      }
      return {
        status: "FAIL",
        evidence: `Standalone governance / cleanroom boundary violation: ${issues.join("; ")}.`
      };
    }
  };
}
function verifyExoSafetyPassport(passport, options = {}) {
  const strict = Boolean(options?.strict);
  const checkedAtIso = (/* @__PURE__ */ new Date()).toISOString();
  let computedDigests = null;
  if (isPlainObject(passport)) {
    try {
      computedDigests = computeDualDigest(passport);
    } catch {
      computedDigests = null;
    }
  }
  const evaluators = buildRuleEvaluators(passport, computedDigests, options);
  const findings = [];
  let passedCount = 0;
  let warningCount = 0;
  let failedCount = 0;
  for (const rule of EXO_SAFETY_RULES) {
    const fn = evaluators[rule.id];
    let outcome;
    try {
      outcome = fn();
    } catch (err) {
      outcome = {
        status: "FAIL",
        evidence: `Rule evaluation error: ${err.message}`
      };
    }
    const status = outcome.status === "PASS" || outcome.status === "WARN" ? outcome.status : "FAIL";
    if (status === "PASS") passedCount += 1;
    else if (status === "WARN") warningCount += 1;
    else failedCount += 1;
    findings.push({
      ruleId: rule.id,
      family: rule.family,
      title: rule.title,
      standardBasis: rule.standardBasis,
      severity: outcome.severity || rule.severity,
      status,
      passed: status === "PASS",
      evidence: outcome.evidence,
      remediation: status === "PASS" ? null : outcome.remediation || rule.remediation
    });
  }
  const totalRules = EXO_SAFETY_RULES.length;
  const scorePct = Number(((passedCount + warningCount * 0.5) / totalRules * 100).toFixed(2));
  let verdict;
  if (failedCount > 0) {
    verdict = "REJECTED_UNSAFE_OR_NONCOMPLIANT";
  } else if (warningCount > 0) {
    verdict = "ADVISORY_WARNINGS";
  } else {
    verdict = "CERTIFIED_SAFE";
  }
  const ok = failedCount === 0 && (!strict || warningCount === 0);
  return {
    ok,
    verdict,
    schemaVersion: isPlainObject(passport) && typeof passport.schemaVersion === "string" ? passport.schemaVersion : null,
    passportId: isPlainObject(passport) && typeof passport.passportId === "string" ? passport.passportId : null,
    tier: isPlainObject(passport) && typeof passport.tier === "string" ? passport.tier : null,
    contractingEntity: isPlainObject(passport) && typeof passport.contractingEntity === "string" ? passport.contractingEntity : null,
    jurisdictionMode: isPlainObject(passport) && typeof passport.jurisdictionMode === "string" ? passport.jurisdictionMode : null,
    scorePct,
    passedCount,
    failedCount,
    warningCount,
    totalRules,
    computedDigests,
    findings,
    checkedAtIso,
    verifierVersion: PACKAGE_VERSION
  };
}
var TIER_PROFILES = Object.freeze({
  TIER_1_SHADOW: Object.freeze({
    shortCode: "T1-SHADOW",
    helmet: {
      headSupportedMassKg: 1.68,
      cgOffsetCm: 1.8,
      staticNeckMomentKgCm: 21.4,
      bluntImpactPeakG: 112.5,
      ballisticStandard: "NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04",
      shellThicknessMm: 6.8,
      blastIcpAttenuationPct: 52.4,
      underWashAmplificationRatio: 0.62
    },
    armor: {
      ballisticRating: "NIJ 0101.07 RF1 / VPAM Class 6",
      nijBfdMm: 22.8,
      vpamBfdMm: 18.6,
      multiHitShots: 4,
      stfJointV50Ms: 785
    },
    biomechanics: {
      passiveLoadBypassPct: 46.5,
      qddUnpoweredBackdriveNm: 0.24,
      emergencyStopTimeMs: 85,
      maxPinchForceN: 92,
      jointInertiaKgM2: 0.12,
      maxJointAngularVelRadS: 5,
      maxBrakingTorqueNm: 15,
      netMetabolicReductionPct: 23.5,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 410,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 6.5
    },
    thermalStealth: {
      peakCoreTempC: 37.9,
      pcmBlackoutMinutes: 38,
      heatExtractionWatts: 165,
      vo2LwIRDeltaEmissivity: -0.54,
      actuatorAcousticDba: 21.2,
      blackoutExternalPlumeWatts: 0
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 88.5,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 9.4,
      neuroHudAutoDeclutterThresholdPct: 74,
      autoTourniquetAlertSec: 1.8,
      quantumNavIndoorSlamCepM: 0.38
    },
    tamperZeroizeMicroseconds: 14.2
  }),
  TIER_2_ASSAULT: Object.freeze({
    shortCode: "T2-ASSAULT",
    helmet: {
      headSupportedMassKg: 2.05,
      cgOffsetCm: 3.1,
      staticNeckMomentKgCm: 26.8,
      bluntImpactPeakG: 118,
      ballisticStandard: "NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04",
      shellThicknessMm: 8.6,
      blastIcpAttenuationPct: 58.2,
      underWashAmplificationRatio: 0.58
    },
    armor: {
      ballisticRating: "NIJ 0101.07 RF2 / VPAM Class 7",
      nijBfdMm: 26.4,
      vpamBfdMm: 20.5,
      multiHitShots: 6,
      stfJointV50Ms: 825
    },
    biomechanics: {
      passiveLoadBypassPct: 58,
      qddUnpoweredBackdriveNm: 0.31,
      emergencyStopTimeMs: 95,
      maxPinchForceN: 108,
      jointInertiaKgM2: 0.18,
      maxJointAngularVelRadS: 5.5,
      maxBrakingTorqueNm: 18,
      netMetabolicReductionPct: 31.2,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 445,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 10.5
    },
    thermalStealth: {
      peakCoreTempC: 38.1,
      pcmBlackoutMinutes: 48,
      heatExtractionWatts: 285,
      vo2LwIRDeltaEmissivity: -0.58,
      actuatorAcousticDba: 24.6,
      blackoutExternalPlumeWatts: 0
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 86,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 10.8,
      neuroHudAutoDeclutterThresholdPct: 75,
      autoTourniquetAlertSec: 2.1,
      quantumNavIndoorSlamCepM: 0.42
    },
    tamperZeroizeMicroseconds: 15.6
  }),
  TIER_3_BREACH: Object.freeze({
    shortCode: "T3-BREACH",
    helmet: {
      headSupportedMassKg: 2.38,
      cgOffsetCm: 4.2,
      staticNeckMomentKgCm: 29.4,
      bluntImpactPeakG: 124.5,
      ballisticStandard: "NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04",
      shellThicknessMm: 11.8,
      blastIcpAttenuationPct: 66.5,
      underWashAmplificationRatio: 0.51
    },
    armor: {
      ballisticRating: "NIJ 0101.07 RF3 / VPAM Class 9",
      nijBfdMm: 29.2,
      vpamBfdMm: 22.1,
      multiHitShots: 8,
      stfJointV50Ms: 890
    },
    biomechanics: {
      passiveLoadBypassPct: 72,
      qddUnpoweredBackdriveNm: 0.38,
      emergencyStopTimeMs: 110,
      maxPinchForceN: 125,
      jointInertiaKgM2: 0.24,
      maxJointAngularVelRadS: 6,
      maxBrakingTorqueNm: 22,
      netMetabolicReductionPct: 38.4,
      rareEarthMagnetGrams: 0,
      batteryWhPerKg: 480,
      batteryThermalBarrierCertified: true,
      cqbEnduranceHours: 12
    },
    thermalStealth: {
      peakCoreTempC: 38.3,
      pcmBlackoutMinutes: 60,
      heatExtractionWatts: 340,
      vo2LwIRDeltaEmissivity: -0.61,
      actuatorAcousticDba: 26.8,
      blackoutExternalPlumeWatts: 0
    },
    sensorsAndCognition: {
      passiveRfVisionEmissionMw: 0,
      sicWaveguideTransmittancePct: 84,
      exteriorEyeGlowNits: 0,
      memsAcousticLatencyMs: 11.5,
      neuroHudAutoDeclutterThresholdPct: 72,
      autoTourniquetAlertSec: 2.4,
      quantumNavIndoorSlamCepM: 0.45
    },
    tamperZeroizeMicroseconds: 16.8
  })
});
function createExamplePassport(tier = "TIER_2_ASSAULT", jurisdiction = "EU") {
  const canonicalTier = normalizeTierArg(tier);
  if (!canonicalTier) {
    throw new Error(
      `Unsupported tier "${tier}". Expected one of: ${VALID_TIERS.join(", ")} (or 1, 2, 3, shadow, assault, breach).`
    );
  }
  const jur = String(jurisdiction || "EU").toUpperCase();
  if (jur !== "EU" && jur !== "US") {
    throw new Error(`Unsupported jurisdiction "${jurisdiction}". Expected "EU" or "US".`);
  }
  const cacheKey = `${canonicalTier}:${jur}`;
  if (cachedExamplePassports.has(cacheKey)) {
    return structuredClone(cachedExamplePassports.get(cacheKey));
  }
  const isEU = jur === "EU";
  const profile = TIER_PROFILES[canonicalTier];
  const basePassport = {
    schemaVersion: SCHEMA_VERSION,
    passportId: `SYZ-EXO-2026-${profile.shortCode}-${jur}-001`,
    generatedAtUtc: "2026-12-21T09:00:00Z",
    tier: canonicalTier,
    contractingEntity: isEU ? "Syzygy Holdings B.V." : "Syzygy Defense, Inc.",
    jurisdictionMode: isEU ? "EU_ITAR_FREE" : "US_FEDERAL_DOD_IC",
    helmet: { ...profile.helmet },
    armor: { ...profile.armor },
    biomechanics: { ...profile.biomechanics },
    thermalStealth: { ...profile.thermalStealth },
    sensorsAndCognition: { ...profile.sensorsAndCognition },
    securityAndPqc: {
      tamperZeroizeMicroseconds: profile.tamperZeroizeMicroseconds,
      cheriMemorySafeCompute: true,
      dualHashSha512: "",
      dualHashSha3_512: "",
      mlDsa87SignatureBytes: ML_DSA_87_SIGNATURE_BYTES2,
      slhDsa256sSignatureBytes: SLH_DSA_256S_SIGNATURE_BYTES,
      pqcSignatureVerified: true,
      zeroItarLeakDeclared: true
    }
  };
  const signed = signExoSafetyPassport(basePassport, getDemoSigningKeys());
  cachedExamplePassports.set(cacheKey, signed);
  return structuredClone(signed);
}
function createUnsafeSamplePassport() {
  const passport = createExamplePassport("TIER_2_ASSAULT", "EU");
  passport.passportId = "SYZ-EXO-2026-UNSAFE-FIXTURE-001";
  passport.helmet.headSupportedMassKg = 2.95;
  passport.armor.vpamBfdMm = 31.4;
  passport.biomechanics.rareEarthMagnetGrams = 185;
  passport.thermalStealth.peakCoreTempC = 39.1;
  passport.sensorsAndCognition.passiveRfVisionEmissionMw = 12.5;
  passport.securityAndPqc.tamperZeroizeMicroseconds = 42;
  passport.contractingEntity = "Unverified Legacy Shell Corp";
  return passport;
}
function severityToSarif(severity, status) {
  if (status === "WARN") return { level: "warning", score: "5.0" };
  switch (severity) {
    case "CRITICAL":
      return { level: "error", score: "9.5" };
    case "HIGH":
      return { level: "error", score: "7.8" };
    case "MEDIUM":
      return { level: "warning", score: "5.5" };
    default:
      return { level: "note", score: "3.0" };
  }
}
function formatSarif(report, targetFile = "exo-safety-passport.json") {
  const ruleIndexMap = /* @__PURE__ */ new Map();
  const sarifRules = EXO_SAFETY_RULES.map((rule, idx) => {
    ruleIndexMap.set(rule.id, idx);
    const { level, score } = severityToSarif(rule.severity, "FAIL");
    return {
      id: rule.id,
      name: `${rule.id.replace(/-/g, "")}_${rule.family}`,
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: `${REPO_URL}#36-rule-open-physics-human-safety-catalog`,
      help: {
        text: `Standard Basis: ${rule.standardBasis}. Remediation: ${rule.remediation}`,
        markdown: `**Family:** \`${rule.family}\`  
**Severity:** \`${rule.severity}\`  
**Standard Basis:** ${rule.standardBasis}  

### Remediation
${rule.remediation}`
      },
      defaultConfiguration: { level },
      properties: {
        family: rule.family,
        standardBasis: rule.standardBasis,
        tags: ["exosuit-safety", "human-safety", "open-physics", "pqc", rule.family.toLowerCase(), ...rule.tags],
        precision: "very-high",
        "security-severity": score
      }
    };
  });
  const normalizedUri = String(targetFile || "exo-safety-passport.json").replace(/^\/+/, "");
  const sarifResults = (report.findings || []).filter((f) => f.status !== "PASS").map((f) => {
    const { level } = severityToSarif(f.severity, f.status);
    const fingerprint = crypto2.createHash("sha256").update(`${f.ruleId}:${normalizedUri}:${f.status}:${f.evidence}`).digest("hex").slice(0, 32);
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
      level,
      message: {
        text: `[${f.status}] ${f.title} (${f.standardBasis}). Evidence: ${f.evidence}${f.remediation ? ` Remediation: ${f.remediation}` : ""}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: normalizedUri },
            region: { startLine: 1 }
          }
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint
      },
      properties: {
        family: f.family,
        status: f.status,
        severity: f.severity,
        standardBasis: f.standardBasis
      }
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: PACKAGE_AUTHOR,
            informationUri: REPO_URL,
            rules: sarifRules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: report.checkedAtIso || (/* @__PURE__ */ new Date()).toISOString()
          }
        ],
        results: sarifResults,
        properties: {
          verdict: report.verdict,
          ok: report.ok,
          tier: report.tier,
          passportId: report.passportId,
          contractingEntity: report.contractingEntity,
          jurisdictionMode: report.jurisdictionMode,
          scorePct: report.scorePct,
          passedCount: report.passedCount,
          failedCount: report.failedCount,
          warningCount: report.warningCount,
          totalRules: report.totalRules,
          computedDigests: report.computedDigests
        }
      }
    ]
  };
}
function formatCycloneDxCbom(report, passport, targetFile = "exo-safety-passport.json") {
  const sec = isPlainObject(passport?.securityAndPqc) ? passport.securityAndPqc : {};
  const exo033Pass = report.findings?.find((f) => f.ruleId === "EXO-033")?.status === "PASS";
  const exo034Pass = report.findings?.find((f) => f.ruleId === "EXO-034")?.status === "PASS";
  const exo035Pass = report.findings?.find((f) => f.ruleId === "EXO-035")?.status === "PASS";
  const components = [];
  if (typeof sec.dualHashSha512 === "string" && HEX_128_RE.test(sec.dualHashSha512)) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto:sha-512",
      name: "SHA-512",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          parameterSetIdentifier: "512",
          executionEnvironment: "software-plain-ram",
          implementationPlatform: "generic",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 3
        },
        oid: "2.16.840.1.101.3.4.2.3"
      },
      properties: [
        { name: "syzygy:verified", value: String(exo033Pass) },
        { name: "syzygy:standard", value: "NIST FIPS 180-4" }
      ]
    });
  }
  if (typeof sec.dualHashSha3_512 === "string" && HEX_128_RE.test(sec.dualHashSha3_512)) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto:sha3-512",
      name: "SHA3-512",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          parameterSetIdentifier: "512",
          executionEnvironment: "software-plain-ram",
          implementationPlatform: "generic",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 3
        },
        oid: "2.16.840.1.101.3.4.2.10"
      },
      properties: [
        { name: "syzygy:verified", value: String(exo033Pass) },
        { name: "syzygy:standard", value: "NIST FIPS 202" }
      ]
    });
  }
  if (decodeHexBytes(sec.mlDsa87SignatureHex)?.length === ML_DSA_87_SIGNATURE_BYTES2) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto:ml-dsa-87",
      name: "ML-DSA-87",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "87",
          executionEnvironment: "software-plain-ram",
          implementationPlatform: "generic",
          cryptoFunctions: ["sign", "verify"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        },
        oid: "2.16.840.1.101.3.4.3.19"
      },
      properties: [
        { name: "syzygy:verified", value: String(exo034Pass && exo035Pass) },
        { name: "syzygy:standard", value: "NIST FIPS 204 / NSA CNSA 2.0" },
        { name: "syzygy:signatureBytes", value: String(ML_DSA_87_SIGNATURE_BYTES2) }
      ]
    });
  }
  if (decodeHexBytes(sec.slhDsa256sSignatureHex)?.length === SLH_DSA_256S_SIGNATURE_BYTES) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto:slh-dsa-shake-256s",
      name: "SLH-DSA-SHAKE-256s",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "SHAKE-256s",
          executionEnvironment: "software-plain-ram",
          implementationPlatform: "generic",
          cryptoFunctions: ["sign", "verify"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        },
        oid: "2.16.840.1.101.3.4.3.30"
      },
      properties: [
        { name: "syzygy:verified", value: String(exo034Pass && exo035Pass) },
        { name: "syzygy:standard", value: "NIST FIPS 205 (Orthogonal Hash-Based)" },
        { name: "syzygy:signatureBytes", value: String(SLH_DSA_256S_SIGNATURE_BYTES) }
      ]
    });
  }
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto2.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.checkedAtIso || (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION
          }
        ]
      },
      component: {
        type: "device",
        name: report.passportId || String(targetFile),
        version: report.tier || "UNKNOWN",
        properties: [
          { name: "syzygy:verdict", value: report.verdict },
          { name: "syzygy:contractingEntity", value: report.contractingEntity || "UNKNOWN" },
          { name: "syzygy:passedRules", value: `${report.passedCount}/${report.totalRules}` }
        ]
      }
    },
    components
  };
}
function formatTextReport(report) {
  const lines = [
    "================================================================================",
    `SYZYGY EXOSUIT & SMART HELMET HUMAN-SAFETY AUDIT (${PACKAGE_NAME} v${report.verifierVersion})`,
    "================================================================================",
    `Verdict         : ${report.verdict}`,
    `Safety Gate     : ${report.ok ? "PASS (CERTIFIED SAFE)" : "FAIL (UNSAFE / NONCOMPLIANT / STRICT VIOLATION)"}`,
    `Score           : ${report.scorePct}% (${report.passedCount}/${report.totalRules} PASS | ${report.warningCount} WARN | ${report.failedCount} FAIL)`,
    `Passport ID     : ${report.passportId || "N/A"}`,
    `Tier / Mode     : ${report.tier || "N/A"} | ${report.jurisdictionMode || "N/A"}`,
    `Entity          : ${report.contractingEntity || "N/A"}`,
    `Checked At UTC  : ${report.checkedAtIso}`
  ];
  if (report.computedDigests) {
    lines.push(
      "--------------------------------------------------------------------------------",
      "COMPUTED DUAL-HASH CANONICAL DIGESTS (node:crypto):",
      `  SHA-512       : ${report.computedDigests.sha512}`,
      `  SHA3-512      : ${report.computedDigests.sha3_512}`,
      `  Dual-Combiner : ${report.computedDigests.dualCombiner}`,
      `  Canonical Len : ${report.computedDigests.canonicalByteLength} bytes UTF-8`
    );
  }
  lines.push(
    "--------------------------------------------------------------------------------",
    "OPEN-PHYSICS HUMAN-SAFETY FAMILY SUMMARY (6 FAMILIES x 6 RULES = 36):"
  );
  for (const fam of RULE_FAMILIES) {
    const meta = RULE_FAMILY_METADATA[fam];
    const famFindings = (report.findings || []).filter((f) => f.family === fam);
    const passN = famFindings.filter((f) => f.status === "PASS").length;
    const warnN = famFindings.filter((f) => f.status === "WARN").length;
    const failN = famFindings.filter((f) => f.status === "FAIL").length;
    const statusTag = failN > 0 ? "FAIL" : warnN > 0 ? "WARN" : "PASS";
    lines.push(
      `  [${statusTag}] ${fam.padEnd(30)} (${meta.ruleRange}) : ${passN}/6 PASS | ${warnN} WARN | ${failN} FAIL`
    );
  }
  const nonPassing = (report.findings || []).filter((f) => f.status !== "PASS");
  lines.push("--------------------------------------------------------------------------------");
  if (nonPassing.length === 0) {
    lines.push("ALL 36 OPEN-PHYSICS HUMAN-SAFETY & REAL DUAL-PQC RULES PASSED (0 FAILURES, 0 WARNINGS).");
  } else {
    lines.push(`NON-PASSING FINDINGS (${nonPassing.length}):`);
    for (const f of nonPassing) {
      lines.push(
        "",
        `[${f.status} / ${f.severity}] ${f.ruleId} (${f.family}) \u2014 ${f.title}`,
        `  Standard Basis : ${f.standardBasis}`,
        `  Evidence       : ${f.evidence}`,
        `  Remediation    : ${f.remediation || "Review and remediate human-safety non-compliance."}`
      );
    }
  }
  lines.push(
    "",
    "================================================================================",
    `Maintained under Apache-2.0 by ${PACKAGE_AUTHOR}`,
    "100% Open Published Human-Safety Standards + Live @noble/post-quantum Verification",
    "================================================================================"
  );
  return `${lines.join("\n")}
`;
}

// packages/syzygy-exo-safety-audit/bin/syzygy-exo-safety-audit.mjs
var __syzUsageErr = false;
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes("--json") || __syzArgv.includes("--sarif") || __syzArgv.includes("--cbom") || __syzArgv.some((a) => a.startsWith("--format=json") || a.startsWith("--format=sarif"));
  const __syzQuiet = __syzArgv.includes("--quiet") || process.env.SYZYGY_QUIET === "1";
  const __syzLic = resolveSyzygyLicense(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = verifySyzygyLicenseOffline(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = formatCiAttestationBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}
`);
  }
  process.on("exit", (code) => {
    try {
      if (__syzUsageErr) return;
      emitProUpgradeCta({ pkgSlug: "exo-safety-audit", starterSkuId: "syz-pqc-radar-mtc-starter-mo", cliffSlug: "cnsa2-cra-nis2-jan1", quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === "number" ? code : 0 });
    } catch {
    }
  });
} catch {
}
var HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Open-Physics Tactical Exosuit & Smart Helmet Human-Safety Validator (Live FIPS 204/205 PQC)
${PACKAGE_AUTHOR} | Apache-2.0 License
Schema: ${SCHEMA_VERSION} | Strictly Open Published Human-Safety Standards Only

USAGE:
  syzygy-exo-safety-audit <command> [options]

COMMANDS:
  verify <file> [--strict] [--json|--sarif|--cbom] [--trusted-mldsa-pk <hex>] [--trusted-slhdsa-pk <hex>] [-o|--out <file>]
      Validate a safety passport JSON file against all 36 rules (EXO-001..EXO-036) + live Dual-PQC verification.
  sarif <file> [-o|--out <out.sarif>] [--strict]
      Validate a safety passport JSON file and emit an OASIS SARIF 2.1.0 report.
  cbom <file> [-o|--out <out.cdx.json>] [--strict]
      Validate a safety passport JSON file and emit a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
  selftest [--json] [-o|--out <file>]
      Run built-in end-to-end self-verification across Tier 1/2/3 passports, unsafe fixture, SARIF 2.1.0, and CycloneDX 1.6.
  rules [--json] [--family <FAMILY>] [-o|--out <file>]
      List all 36 open-physics human-safety rules (EXO-001..EXO-036).
  example [tier] [--jurisdiction EU|US] [--unsafe] [-o|--out <file>]
      Emit a cryptographically signed compliant example passport (tier: ${VALID_TIERS.join(" | ")}; default: TIER_2_ASSAULT).
  version
      Print CLI version.
  --help, -h
      Show this help message.

GLOBAL OPTIONS:
  --license <path|b64>  Optional offline ML-DSA-87 .syzygy-lic.json license attestation
  --crl <path>          Optional offline signed revocation list
  --quiet               Suppress non-essential banner/CTA stderr output

FAMILIES:
  ${RULE_FAMILIES.join(", ")}

EXIT CODES:
  0   CERTIFIED_SAFE (or ADVISORY_WARNINGS without --strict)
  1   REJECTED_UNSAFE_OR_NONCOMPLIANT, ADVISORY_WARNINGS under --strict, or invalid/unreadable JSON
  2   Invalid usage, missing required arguments, or unsupported flags/commands
`;
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(["json", "sarif", "cbom", "strict", "unsafe", "help", "version", "quiet"]);
var VALUE_FLAGS = /* @__PURE__ */ new Set([
  "jurisdiction",
  "out",
  "family",
  "license",
  "crl",
  "trusted-mldsa-pk",
  "trusted-slhdsa-pk"
]);
function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "-h" || token === "--help") {
      flags.help = true;
    } else if (token === "-V" || token === "--version") {
      flags.version = true;
    } else if (token === "-o") {
      const next = argv[i + 1];
      if (next === void 0 || next.startsWith("-")) {
        return { error: "Flag -o requires an output file path." };
      }
      flags.out = next;
      i += 1;
    } else if (token.startsWith("-o=")) {
      const val = token.slice(3);
      if (!val) return { error: "Flag -o requires an output file path." };
      flags.out = val;
    } else if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      const key = eq !== -1 ? token.slice(2, eq) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eq !== -1) {
          const v = token.slice(eq + 1).toLowerCase();
          flags[key] = v === "true" || v === "1";
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eq !== -1) {
          flags[key] = token.slice(eq + 1);
        } else {
          const next = argv[i + 1];
          if (next === void 0 || next.startsWith("-")) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith("-") && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positionals.push(token);
    }
  }
  return { flags, positionals, error: null };
}
function emitOutput(content, outPath) {
  const finalStr = content.endsWith("\n") ? content : `${content}
`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs2.mkdirSync(path.dirname(resolved), { recursive: true });
    fs2.writeFileSync(resolved, finalStr, "utf8");
    return resolved;
  }
  process.stdout.write(finalStr);
  return null;
}
function loadPassportFile(filePath) {
  let raw;
  try {
    raw = fs2.readFileSync(path.resolve(filePath), "utf8");
  } catch (err) {
    process.stderr.write(`Error reading safety passport "${filePath}": ${err.message}
`);
    return { ok: false };
  }
  try {
    return { ok: true, passport: JSON.parse(raw) };
  } catch (err) {
    process.stderr.write(`Error parsing JSON safety passport "${filePath}": ${err.message}
`);
    return { ok: false };
  }
}
function buildVerifyOptions(flags) {
  return {
    strict: Boolean(flags.strict),
    trustedMlDsa87PublicKeyHex: flags["trusted-mldsa-pk"] || void 0,
    trustedSlhDsa256sPublicKeyHex: flags["trusted-slhdsa-pk"] || void 0
  };
}
function handleVerify(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write("Error: `verify` requires exactly one <file> argument.\n");
    return 2;
  }
  const formatCount = Number(Boolean(flags.json)) + Number(Boolean(flags.sarif)) + Number(Boolean(flags.cbom));
  if (formatCount > 1) {
    __syzUsageErr = true;
    process.stderr.write("Error: Cannot combine --json, --sarif, and --cbom simultaneously.\n");
    return 2;
  }
  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;
  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));
  let output;
  if (flags.sarif) {
    output = JSON.stringify(formatSarif(report, filePath), null, 2);
  } else if (flags.cbom) {
    output = JSON.stringify(formatCycloneDxCbom(report, loaded.passport, filePath), null, 2);
  } else if (flags.json) {
    output = JSON.stringify(report, null, 2);
  } else {
    output = formatTextReport(report);
  }
  const written = emitOutput(output, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `Safety audit ${report.verdict} (${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL). Report written to ${written}
`
    );
  }
  return report.ok ? 0 : 1;
}
function handleSarif(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write("Error: `sarif` requires exactly one <file> argument.\n");
    return 2;
  }
  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;
  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));
  const sarifJson = JSON.stringify(formatSarif(report, filePath), null, 2);
  const written = emitOutput(sarifJson, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `OASIS SARIF 2.1.0 report (${report.verdict}: ${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL) written to ${written}
`
    );
  }
  return report.ok ? 0 : 1;
}
function handleCbom(positionals, flags) {
  if (positionals.length !== 1) {
    __syzUsageErr = true;
    process.stderr.write("Error: `cbom` requires exactly one <file> argument.\n");
    return 2;
  }
  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;
  const report = verifyExoSafetyPassport(loaded.passport, buildVerifyOptions(flags));
  const cbomJson = JSON.stringify(formatCycloneDxCbom(report, loaded.passport, filePath), null, 2);
  const written = emitOutput(cbomJson, flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(
      `CycloneDX 1.6 CBOM (${report.verdict}: ${report.passedCount}/${report.totalRules} PASS) written to ${written}
`
    );
  }
  return report.ok ? 0 : 1;
}
function handleSelftest(flags) {
  const t1Eu = createExamplePassport("TIER_1_SHADOW", "EU");
  const t2Us = createExamplePassport("TIER_2_ASSAULT", "US");
  const t3Eu = createExamplePassport("TIER_3_BREACH", "EU");
  const unsafe = createUnsafeSamplePassport();
  const r1 = verifyExoSafetyPassport(t1Eu, { strict: true });
  const r2 = verifyExoSafetyPassport(t2Us, { strict: true });
  const r3 = verifyExoSafetyPassport(t3Eu, { strict: true });
  const rUnsafe = verifyExoSafetyPassport(unsafe, { strict: false });
  const sarif = formatSarif(rUnsafe, "sample-unsafe-passport.json");
  const cbom = formatCycloneDxCbom(r2, t2Us, "tier2-assault-us.json");
  const unsafeFailedIds = new Set(
    rUnsafe.findings.filter((f) => f.status === "FAIL").map((f) => f.ruleId)
  );
  const requiredCatches = ["EXO-002", "EXO-010", "EXO-016", "EXO-019", "EXO-025", "EXO-031", "EXO-033", "EXO-035", "EXO-036"];
  const allCaught = requiredCatches.every((id) => unsafeFailedIds.has(id));
  const checks = [
    {
      name: "TIER_1_SHADOW (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS (Live Dual-PQC)",
      passed: r1.ok === true && r1.verdict === "CERTIFIED_SAFE" && r1.passedCount === 36 && r1.failedCount === 0,
      detail: `${r1.verdict} (${r1.passedCount}/${r1.totalRules})`
    },
    {
      name: "TIER_2_ASSAULT (US_FEDERAL_DOD_IC / Syzygy Defense, Inc.) 36/36 PASS (Live Dual-PQC)",
      passed: r2.ok === true && r2.verdict === "CERTIFIED_SAFE" && r2.passedCount === 36 && r2.failedCount === 0,
      detail: `${r2.verdict} (${r2.passedCount}/${r2.totalRules})`
    },
    {
      name: "TIER_3_BREACH (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS (Live Dual-PQC)",
      passed: r3.ok === true && r3.verdict === "CERTIFIED_SAFE" && r3.passedCount === 36 && r3.failedCount === 0,
      detail: `${r3.verdict} (${r3.passedCount}/${r3.totalRules})`
    },
    {
      name: "Unsafe fixture rejection across all 6 families incl. live digest & PQC tamper (EXO-002..EXO-036)",
      passed: rUnsafe.ok === false && rUnsafe.verdict === "REJECTED_UNSAFE_OR_NONCOMPLIANT" && allCaught,
      detail: `${rUnsafe.verdict} (failed=${rUnsafe.failedCount}, caught=[${requiredCatches.filter((id) => unsafeFailedIds.has(id)).join(", ")}])`
    },
    {
      name: "OASIS SARIF 2.1.0 schema & 36-rule driver output",
      passed: sarif.version === "2.1.0" && Array.isArray(sarif.runs) && sarif.runs[0]?.tool?.driver?.rules?.length === 36 && sarif.runs[0]?.results?.length === rUnsafe.failedCount + rUnsafe.warningCount,
      detail: `version=${sarif.version}, rules=${sarif.runs[0]?.tool?.driver?.rules?.length}, results=${sarif.runs[0]?.results?.length}`
    },
    {
      name: "CycloneDX 1.6 CBOM with exact NIST CSOR OIDs (4 verified cryptographic assets)",
      passed: cbom.bomFormat === "CycloneDX" && cbom.specVersion === "1.6" && cbom.components.length === 4,
      detail: `bomFormat=${cbom.bomFormat}, specVersion=${cbom.specVersion}, components=${cbom.components.length}`
    }
  ];
  const allPassed = checks.every((c) => c.passed);
  if (flags.json) {
    emitOutput(
      JSON.stringify(
        {
          ok: allPassed,
          package: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          schemaVersion: SCHEMA_VERSION,
          totalRules: EXO_SAFETY_RULES.length,
          checks
        },
        null,
        2
      ),
      flags.out
    );
  } else {
    const lines = [
      "================================================================================",
      `SYZYGY EXO-SAFETY-AUDIT SELF-TEST (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
      "================================================================================",
      ...checks.map((c) => `  [${c.passed ? "PASS" : "FAIL"}] ${c.name} -> ${c.detail}`),
      "--------------------------------------------------------------------------------",
      `RESULT: ${allPassed ? "ALL SELF-TESTS PASSED (6/6)" : "SELF-TEST FAILED"}`,
      "================================================================================"
    ];
    emitOutput(lines.join("\n"), flags.out);
  }
  return allPassed ? 0 : 1;
}
function handleExample(positionals, flags) {
  if (positionals.length > 1) {
    __syzUsageErr = true;
    process.stderr.write("Error: `example` accepts at most one optional [tier] positional argument.\n");
    return 2;
  }
  const jur = (flags.jurisdiction || "EU").toUpperCase();
  if (jur !== "EU" && jur !== "US") {
    __syzUsageErr = true;
    process.stderr.write(`Error: Invalid --jurisdiction "${flags.jurisdiction}". Expected EU or US.
`);
    return 2;
  }
  if (flags.unsafe) {
    const unsafe = createUnsafeSamplePassport();
    const written2 = emitOutput(JSON.stringify(unsafe, null, 2), flags.out);
    if (written2 && !flags.quiet) {
      process.stderr.write(`Generated unsafe sample safety passport -> ${written2}
`);
    }
    return 0;
  }
  const canonicalTier = normalizeTierArg(positionals[0]);
  if (!canonicalTier) {
    __syzUsageErr = true;
    process.stderr.write(
      `Error: Unknown tier "${positionals[0]}". Expected one of: ${VALID_TIERS.join(", ")} (or 1, 2, 3, shadow, assault, breach).
`
    );
    return 2;
  }
  const passport = createExamplePassport(canonicalTier, jur);
  const written = emitOutput(JSON.stringify(passport, null, 2), flags.out);
  if (written && !flags.quiet) {
    process.stderr.write(`Generated Dual-PQC signed ${canonicalTier} (${jur}) safety passport -> ${written}
`);
  }
  return 0;
}
function handleRules(flags) {
  const family = flags.family ? String(flags.family).toUpperCase() : void 0;
  if (family && !RULE_FAMILIES.includes(family)) {
    __syzUsageErr = true;
    process.stderr.write(
      `Error: Unknown --family "${flags.family}". Expected one of: ${RULE_FAMILIES.join(", ")}
`
    );
    return 2;
  }
  const rules = listRulesByFamily(family);
  if (flags.json) {
    emitOutput(JSON.stringify({ totalRules: rules.length, rules }, null, 2), flags.out);
    return 0;
  }
  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} \u2014 Open-Physics Human-Safety Rules (${rules.length})`,
    "--------------------------------------------------------------------------------"
  ];
  for (const r of rules) {
    lines.push(`${r.id} [${r.severity.padEnd(8)}] (${r.family}) ${r.title}`);
    lines.push(`       Standard Basis: ${r.standardBasis}`);
  }
  emitOutput(lines.join("\n"), flags.out);
  return 0;
}
function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs[0] === "--help" || rawArgs[0] === "-h" || rawArgs[0] === "help") {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (rawArgs.length === 1 && (rawArgs[0] === "version" || rawArgs[0] === "--version" || rawArgs[0] === "-V")) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}
`);
    return 0;
  }
  const command = rawArgs[0];
  const parsed = parseArgs(rawArgs.slice(1));
  if (parsed.error) {
    __syzUsageErr = true;
    process.stderr.write(`Error: ${parsed.error}
Run \`syzygy-exo-safety-audit --help\` for usage.
`);
    return 2;
  }
  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}
`);
    return 0;
  }
  switch (command) {
    case "verify":
      return handleVerify(positionals, flags);
    case "sarif":
      return handleSarif(positionals, flags);
    case "cbom":
      return handleCbom(positionals, flags);
    case "selftest":
      return handleSelftest(flags);
    case "rules":
      return handleRules(flags);
    case "example":
      return handleExample(positionals, flags);
    case "version":
      process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}
`);
      return 0;
    default:
      __syzUsageErr = true;
      process.stderr.write(
        `Error: Unknown command "${command}". Run \`syzygy-exo-safety-audit --help\` for usage.
`
      );
      return 2;
  }
}
process.exitCode = main();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
