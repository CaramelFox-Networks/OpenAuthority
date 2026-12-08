/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { D1Database, Queue, R2Bucket } from "@cloudflare/workers-types/experimental";
import type { WeakLink } from "./dnssec";

export interface Env {
  DB: D1Database;
  /** Optional: per-CA checks are queued here and run in their own invocations (src/jobs/validator.ts) */
  VERIFY_QUEUE?: Queue<{ caId: number }>;
  /** Optional, public: the static tlog-tiles mirror of the log (src/jobs/tlog-mirror.ts) */
  TLOG_BUCKET?: R2Bucket;
  /** The checkpoint origin and key name for the mirror's signed notes (default tlog.openauthority.dev) */
  TLOG_ORIGIN?: string;
  /** Optional, private: a daily export of every table (src/jobs/backup.ts, docs/BACKUPS.md) */
  BACKUP_BUCKET?: R2Bucket;
  DISCORD_WEBHOOK_URL?: string;
  /** "changes": post only failed checks and status changes (default: everything) */
  DISCORD_NOTIFY?: string;
  /** PKCS#8 key (PEM or base64) for signing the mobileconfig export; needs MOBILECONFIG_SIGNING_CERT */
  MOBILECONFIG_SIGNING_KEY?: string;
  /** PEM: the profile signing certificate first, then any intermediates */
  MOBILECONFIG_SIGNING_CERT?: string;
  /** "true": refuse new CAs unless every domain's check is DNSSEC-proven (existing CAs are unaffected) */
  REQUIRE_DNSSEC_FOR_NEW_CAS?: string;
  /** Base URL for links in notifications (default https://openauthority.dev/api) */
  PUBLIC_API_URL?: string;
  SIGNING_PRIVATE_KEY?: string;
  SIGNING_PUBLIC_KEY?: string;
  SIGNING_PUBLIC_KEY_PEM?: string; 
  /** Hybrid log keys (src/crypto/log-keys.ts, docs/LOG_KEYS.md): 32-byte seeds, base64 */
  LOG_ED25519_SEED?: string;
  LOG_MLDSA65_SEED?: string;
  TIMESTAMP_SERVICE_URL?: string;
  REKOR_URL?: string;
  /** "report" = log name-constraint re-evaluation results without changing data. Default: enforce. */
  CONSTRAINT_REEVALUATION_MODE?: string;
}

export interface NameConstraints {
  permittedDNS: string[];
  permittedIP: string[];
  excludedDNS: string[];
  excludedIP: string[];
  /** rfc822Name constraints: "user@host", "host" or ".host" (RFC 5280 §4.2.1.10) */
  permittedEmail: string[];
  excludedEmail: string[];
}

// Properly typed Basic Constraints
export interface BasicConstraints {
  isCA: boolean;
  pathLenConstraint?: number;
}

export interface ParsedCertificate {
  fingerprint_sha512: string;
  fingerprint_sha256: string;
  subject: string;
  issuer: string;
  serialNumber: string;
  notBefore: Date;
  notAfter: Date;
  pemData: string;
  nameConstraints: NameConstraints;
  basicConstraints: BasicConstraints;
  isCA: boolean;
}

export interface CertificateAuthority {
  id: number;
  fingerprint_sha512: string;
  fingerprint_sha256: string;
  subject: string;
  issuer: string;
  serial_number: string;
  not_before: string;
  not_after: string;
  pem_data: string;
  name_constraints_dns: string;
  name_constraints_ip: string;
  verified_at: string;
  last_check_at: string;
  status: 'active' | 'probationary' | 'revoked' | 'expired';
  created_at: string;
  consecutive_failures?: number;
  successful_verification_count?: number;
  /** Set when a re-enrollment replaced this certificate (see src/routes/reenroll.ts) */
  superseded_by?: number | null;
}

export interface VerificationResult {
  success: boolean;
  domain?: string;
  ip?: string;
  expectedHash: string;
  foundHash?: string;
  error?: string;
  resolverResults?: ResolverResult[];
  /** DNSKEY / DS answers from the zone up to the root, for offline DNSSEC validation */
  dnssecChain?: DnssecChainEntry[];
  /** What DNSSEC validation at check time found (src/dnssec.ts) */
  dnssec?: DnssecStatus;
}

/**
 * proven: a resolver's signed answer validated to the IANA root.
 * unsigned: no answer was signed, and no zone holding the name is proven signed.
 * unsupported: signed only with algorithms WebCrypto lacks (Ed448), so not checked.
 * invalid: a signed zone, but no answer validated (the check fails).
 */
export interface DnssecStatus {
  /** "weak": validates to the root, but a zone below the TLD uses a weak algorithm (src/dnssec.ts) */
  status: "proven" | "weak" | "unsigned" | "unsupported" | "invalid";
  detail?: string;
  /** For "proven" and "weak" (evidence since December 2026): every weak link of the chain, the TLD and root included */
  weak_links?: WeakLink[];
}

/** One DNSKEY or DS answer of a DNSSEC chain, as a resolver returned it. */
export interface DnssecChainEntry {
  name: string;
  type: "DNSKEY" | "DS";
  resolver?: string;
  /** Raw DNS response (wire format, base64) */
  response?: string;
  error?: string;
}

// Multi-resolver DNS validation 
export interface ResolverResult {
  resolver: string;
  success: boolean;
  records?: string[];
  error?: string;
  responseTime?: number;
  /** Name queried (the _openauthority label or the apex) */
  query?: string;
  /** DoH request URL, including the base64url DNS query */
  url?: string;
  /** Raw DNS response (wire format, base64) */
  response?: string;
  /** AD bit: the resolver says it validated the answer with DNSSEC */
  authenticated?: boolean;
  /** RRSIG records in the answer section */
  signatures?: number;
  /** The operator's own resolver: recorded, but never counted toward agreement */
  witness?: boolean;
  /** Queries sent when more than one was needed (retries after SERVFAIL, timeouts and the like) */
  attempts?: number;
}

// RDAP proof structure
export interface RDAPProof {
  ip: string;
  rdapServer: string;
  queryTimestamp: string;
  responseHash: string;
  matchLocation: 'remarks' | 'description' | 'notices' | 'not_found';
  matchedText?: string;
  networkHandle?: string;
  networkStartAddress?: string;
  networkEndAddress?: string;
  fullResponse?: any;
}

export type AuditEventType = 
  | 'certificate_added'
  | 'dns'
  | 'whois'
  | 'certificate_promoted'
  | 'certificate_revoked'
  | 'certificate_expired'
  | 'constraints_reevaluated'
  | 'certificate_reinstated'
  | 'certificate_superseded'
  | 'certificate_reenrolled'
  | 'external_anchor'; 

/** The CA's public key and signature algorithm, for display. */
export interface KeyInfo {
  /** "RSA", "RSA-PSS", "EC", "Ed25519", "Ed448", or the key algorithm's OID */
  type: string;
  /** RSA modulus size */
  bits?: number;
  /** EC curve: "P-256", "P-384", "P-521", or its OID */
  curve?: string;
  /** OpenSSL name, e.g. "sha256WithRSAEncryption", "ecdsa-with-SHA256", or the OID */
  signature_algorithm: string;
}

/**
 * "permitted": the CA may issue only for its permitted IP ranges (each RDAP-verified).
 * "excluded": no permitted ranges, and all of IPv4 and IPv6 (0.0.0.0/0 and ::/0) excluded.
 * "unconstrained": anything else; the CA can sign for IP addresses nothing verifies.
 */
export type IpScope = "permitted" | "excluded" | "unconstrained";

export interface CertificateDetails extends CertificateAuthority {
  /** Permitted email (rfc822Name) constraints, read from the certificate */
  name_constraints_email: string[];
  /** Whether IP addresses are verified (permitted), all excluded, or left open (unconstrained) */
  ip_scope: IpScope;
  /** The CA's key and signature algorithm, or null if the stored certificate doesn't parse */
  key: KeyInfo | null;
  /** The latest successful DNS or RDAP check, or null if there has been none */
  last_success_at: string | null;
  /** The CA that re-enrolled with a narrower certificate, replacing this one */
  superseded_by: number | null;
  /** The CA this one replaced by re-enrolling */
  reenrolled_from: number | null;
  history_ca_ids: number[];
  audit_log: AuditLogEntry[];
  first_seen: string;
  /** When probation started: first_seen, or the latest re-verification reinstatement, which starts it over */
  probation_started_at: string;
  last_verified: string | null;
  next_verification: string;
  total_successful_verifications: number;
  total_failed_verifications: number;
  eligibility_status: {
    eligible_for_export: boolean;
    reason?: string;
  };
}

export interface AuditLogEntry {
  id: number;
  ca_id: number;
  check_type: AuditEventType;
  target: string;
  success: boolean;
  details: string;
  checked_at: string;
  nonce?: string;
  previous_hash?: string;
  entry_hash?: string;
  external_anchor?: ExternalAnchor;
}

// External audit checkpoint
export interface ExternalAnchor {
  type: 'rfc3161' | 'blockchain' | 'transparency_log' | 'rekor';
  timestamp: string;
  proof: string;
  serviceUrl?: string;
  transactionId?: string;
  submitted_body?: string;
}


// ============================================================
// EXPLICIT THREAT MODEL
// ============================================================
/**
 * THREAT MODEL DOCUMENTATION
 * 
 * OpenAuthority - Security Assumptions and Threat Analysis
 * 
 * === WHAT WE PROTECT AGAINST ===
 * 
 * 1. UNAUTHORIZED CERTIFICATE ISSUANCE
 *    - Threat: Attacker creates CA and issues certs for domains they don't control
 *    - Mitigation: DNS TXT verification proves domain ownership
 *    - Mitigation: Name Constraints limit CA scope to declared domains only
 * 
 * 2. ROGUE CA INJECTION
 *    - Threat: Attacker directly inserts CA into database bypassing verification
 *    - Mitigation: Audit log cross-verification (verifyCertificateEligibility)
 *    - Mitigation: Merkle tree + signed, Rekor-anchored checkpoints make tampering detectable
 *    - Mitigation: External anchoring provides tamper-evident timestamps
 * 
 * 3. DOMAIN TAKEOVER ATTACKS
 *    - Threat: Attacker gains temporary DNS control, adds malicious CA
 *    - Mitigation: 7-day probationary period with repeated verification
 *    - Mitigation: Continuous re-verification (6h probationary, 24h active)
 *    - Mitigation: Multi-resolver DNS validation prevents single-resolver poisoning
 * 
 * 4. AUDIT LOG TAMPERING
 *    - Threat: Operator or attacker modifies historical audit entries
 *    - Mitigation: RFC 6962 Merkle tree; checkpoints chained and signed
 *    - Mitigation: Checkpoints anchored in Rekor and RFC 3161 at their original time
 *    - Mitigation: Public audit log export allows independent verification
 * 
 * 5. STALE/ABANDONED CAs
 *    - Threat: CA owner loses control of domain, CA remains trusted
 *    - Mitigation: Continuous verification revokes CAs that fail checks
 *    - Mitigation: MAX_CONSECUTIVE_FAILURES (3) triggers automatic revocation
 * 
 * === WHAT WE DO NOT PROTECT AGAINST ===
 * 
 * 1. MALICIOUS OPERATOR (see OPERATOR_TRUST_ASSUMPTIONS)
 *    - A malicious operator with database access could theoretically:
 *      - Modify the database directly (mitigated by audit log verification)
 *      - Suppress verification failures (mitigated by external anchoring)
 *      - Issue false audit entries (DNS evidence makes them checkable for DNSSEC zones)
 * 
 * 2. COMPROMISED DNS INFRASTRUCTURE
 *    - If ALL queried DNS resolvers are compromised, verification can be bypassed
 *    - Mitigation: Multi-resolver validation reduces this risk
 * 
 * 3. COMPROMISED RDAP/WHOIS INFRASTRUCTURE
 *    - If RIR RDAP servers are compromised, IP verification can be bypassed
 *    - This is considered out of scope (RIR compromise is catastrophic)
 * 
 * 4. CERTIFICATE PRIVATE KEY COMPROMISE
 *    - We verify domain ownership, not key security
 *    - CA operators are responsible for their own key management
 * 
 * 5. CLIENT-SIDE TRUST STORE TAMPERING
 *    - Once exported, trust store integrity is user's responsibility
 *    - Mitigation: Signed manifests allow verification of export integrity
 */
export const THREAT_MODEL_VERSION = "1.1.0";

// ============================================================
// OPERATOR TRUST ASSUMPTIONS
// ============================================================
/**
 * OPERATOR TRUST ASSUMPTIONS
 * 
 * This documents what trust users place in the OpenAuthority operator.
 * 
 * === TRUST ASSUMPTIONS ===
 * 
 * 1. CODE INTEGRITY
 *    - Users trust that the deployed code matches the published source
 *    - Verification: Code is open source, deployments can be audited
 * 
 * 2. VERIFICATION EXECUTION
 *    - Users trust that DNS/RDAP verification actually runs as documented
 *    - Verification: Audit log with external anchors provides evidence
 *    - Verification: Multi-resolver results are logged for transparency
 * 
 * 3. NO SELECTIVE SUPPRESSION
 *    - Users trust operator doesn't selectively hide verification failures
 *    - Verification: External timestamps make gaps in audit log detectable
 *    - Verification: Public audit export allows community monitoring
 * 
 * 4. INFRASTRUCTURE SECURITY
 *    - Users trust operator maintains secure infrastructure
 *    - This includes: database security, API security, key management
 * 
 * === TRUST MINIMIZATION MEASURES ===
 * 
 * 1. CRYPTOGRAPHIC AUDIT LOG
 *    - Merkle tree + anchored checkpoints make modification of history detectable
 *    - External anchoring provides independent timestamp verification
 * 
 * 2. ELIGIBILITY CROSS-VERIFICATION
 *    - Export doesn't trust database status field alone
 *    - Verifies against audit log to detect direct database manipulation
 * 
 * 3. PUBLIC TRANSPARENCY
 *    - Full audit log is exportable and verifiable by anyone
 *    - Signed manifests allow verification of export integrity
 * 
 * 4. REPRODUCIBLE EXPORTS
 *    - Trust store generation is deterministic
 *    - Same inputs produce same outputs, enabling independent verification
 * 
 * === WHAT OPERATOR CANNOT DO (with mitigations working) ===
 * 
 * - Add CA without DNS verification (audit log would lack dns events)
 * - Backdate CA addition (external timestamps prevent this)
 * - Silently remove verification failures (anchored checkpoints would no longer match)
 * - Claim more verifications than occurred (external anchors bound count)
 * 
 * === WHAT OPERATOR COULD THEORETICALLY DO ===
 * 
 * - Delay publishing verification failures (bounded by anchor frequency)
 * - Choose which external anchor service to use
 * - Decide operational parameters (probation period, check frequency)
 * 
 * Users who require zero operator trust should run their own instance.
 */
export const OPERATOR_TRUST_VERSION = "1.0.0";
