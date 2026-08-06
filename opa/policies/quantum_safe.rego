package policies.quantum_safe

import future.keywords.contains
import future.keywords.if
import future.keywords.in

# Mirrors the classification logic CBOMkit's own BasicQuantumSafeComplianceService
# uses (asymmetric primitives get whitelist-checked, symmetric ones are N/A,
# unclear ones are unknown) - fixed here to actually null-check cryptoProperties
# and filter to cryptographic-asset components, which the built-in fallback
# does not do.

asymmetric_primitives := {"signature", "key-agree", "kem", "pke"}

unclear_primitives := {"unknown", "other"}

pqc_name_keywords := {
	"ml-kem", "ml-dsa", "slh-dsa", "pqxdh", "bike", "mceliece",
	"frodokem", "hqc", "kyber", "crystals", "falcon", "mayo",
	"sphincs", "xmss", "lms", "dilithium", "ntru",
}

pqc_oids := {
	"1.3.6.1.4.1.2.267.12.4.4", "1.3.6.1.4.1.2.267.12.6.5", "1.3.6.1.4.1.2.267.12.8.7",
	"1.3.9999.6.4.16", "1.3.9999.6.7.16", "1.3.9999.6.4.13", "1.3.9999.6.7.13",
	"1.3.9999.6.5.12", "1.3.9999.6.8.12", "1.3.9999.6.5.10", "1.3.9999.6.8.10",
	"1.3.9999.6.6.12", "1.3.9999.6.9.12", "1.3.9999.6.6.10", "1.3.9999.6.9.10",
	"1.3.6.1.4.1.22554.5.6.1", "1.3.6.1.4.1.22554.5.6.2", "1.3.6.1.4.1.22554.5.6.3",
}

name_matches_whitelist(name) if {
	some kw in pqc_name_keywords
	contains(lower(name), kw)
}

# assetType == "algorithm" but no algorithmProperties block at all
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	not c.cryptoProperties.algorithmProperties
	finding := {
		"rule": "algorithm-properties-missing",
		"result": "unknown",
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties",
	}
}

# explicit positive NIST quantum security level -> safe, regardless of primitive
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	level := c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel
	level > 0
	finding := {
		"rule": "nist-quantum-security-level-positive",
		"result": "quantum-safe",
		"value": sprintf("%v", [level]),
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.nistQuantumSecurityLevel",
	}
}

# asymmetric + OID on the PQC whitelist -> safe
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	ap.primitive in asymmetric_primitives
	# object.get with a default keeps this expression defined even when oid
	# is absent - a bare `c.cryptoProperties.oid in pqc_oids` would make the
	# whole "in" comparison undefined (not just false) when oid is missing,
	# and `not <undefined "in" expression>` does NOT reliably negate to true
	# in Rego the way `not <undefined bare reference>` does.
	oid := object.get(c.cryptoProperties, "oid", "")
	oid in pqc_oids
	finding := {
		"rule": "oid-whitelist-match",
		"result": "quantum-safe",
		"value": oid,
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.oid",
	}
}

# asymmetric + name matches a PQC keyword (and OID didn't already match) -> safe
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	ap.primitive in asymmetric_primitives
	oid := object.get(c.cryptoProperties, "oid", "")
	not oid in pqc_oids
	name_matches_whitelist(c.name)
	finding := {
		"rule": "name-whitelist-match",
		"result": "quantum-safe",
		"value": c.name,
		"bom-ref": c["bom-ref"],
		"property": "name",
	}
}

# asymmetric, no whitelist match on OID or name -> vulnerable
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	ap.primitive in asymmetric_primitives
	oid := object.get(c.cryptoProperties, "oid", "")
	not oid in pqc_oids
	not name_matches_whitelist(c.name)
	finding := {
		"rule": "asymmetric-not-whitelisted",
		"result": "quantum-vulnerable",
		"value": ap.primitive,
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.primitive",
	}
}

# primitive present but unclear (unknown/other) -> unknown
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	ap.primitive in unclear_primitives
	finding := {
		"rule": "primitive-unclear",
		"result": "unknown",
		"value": ap.primitive,
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.primitive",
	}
}

# primitive missing entirely -> unknown
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	not ap.primitive
	finding := {
		"rule": "primitive-missing",
		"result": "unknown",
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.primitive",
	}
}

# symmetric primitive (not asymmetric, not unclear, not missing) -> not applicable
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType == "algorithm"
	ap := c.cryptoProperties.algorithmProperties
	not ap.nistQuantumSecurityLevel
	ap.primitive
	not ap.primitive in asymmetric_primitives
	not ap.primitive in unclear_primitives
	finding := {
		"rule": "symmetric-not-applicable",
		"result": "na",
		"value": ap.primitive,
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.primitive",
	}
}

# non-algorithm crypto assets (certificate, protocol, related-crypto-material) -> not applicable
findings contains finding if {
	some c in input.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.assetType != "algorithm"
	finding := {
		"rule": "non-algorithm-asset-type",
		"result": "na",
		"value": c.cryptoProperties.assetType,
		"bom-ref": c["bom-ref"],
		"property": "cryptoProperties.assetType",
	}
}
