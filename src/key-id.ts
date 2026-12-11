/**
 * Stable, namespaced key identifiers understood by Majik Contact.
 *
 * These names and serialized values mirror the current Majik Key `KeyId`
 * namespace. Majik Contact deliberately owns this local identifier list so
 * its runtime package remains independent of Majik Key.
 *
 * An identifier only labels public-key material. Its presence does not imply
 * that this package implements, validates, or supports the corresponding
 * cryptographic operation.
 */
export const ContactKeyId = Object.freeze({
  // classic
  X25519: "classic:x25519",
  ED25519: "classic:ed25519",

  // post-quantum KEM
  ML_KEM_512: "pq:ml-kem-512",
  ML_KEM_768: "pq:ml-kem-768",
  ML_KEM_1024: "pq:ml-kem-1024",
  HQC_128: "pq:hqc-128",
  HQC_192: "pq:hqc-192",
  HQC_256: "pq:hqc-256",

  // post-quantum signatures
  ML_DSA_44: "pq:ml-dsa-44",
  ML_DSA_65: "pq:ml-dsa-65",
  ML_DSA_87: "pq:ml-dsa-87",

  // stateless hash-based signatures
  SLH_DSA_SHA2_128S: "pq:slh-dsa-sha2-128s",
  SLH_DSA_SHA2_128F: "pq:slh-dsa-sha2-128f",
  SLH_DSA_SHA2_192S: "pq:slh-dsa-sha2-192s",
  SLH_DSA_SHA2_192F: "pq:slh-dsa-sha2-192f",
  SLH_DSA_SHA2_256S: "pq:slh-dsa-sha2-256s",
  SLH_DSA_SHA2_256F: "pq:slh-dsa-sha2-256f",
  SLH_DSA_SHAKE_128S: "pq:slh-dsa-shake-128s",
  SLH_DSA_SHAKE_128F: "pq:slh-dsa-shake-128f",
  SLH_DSA_SHAKE_192S: "pq:slh-dsa-shake-192s",
  SLH_DSA_SHAKE_192F: "pq:slh-dsa-shake-192f",
  SLH_DSA_SHAKE_256S: "pq:slh-dsa-shake-256s",
  SLH_DSA_SHAKE_256F: "pq:slh-dsa-shake-256f",

  // Falcon Round 3 identifiers
  FALCON_512: "pq:falcon-512",
  FALCON_1024: "pq:falcon-1024",

  // reserved FN-DSA identifiers
  FN_DSA_512: "pq:fn-dsa-512",
  FN_DSA_1024: "pq:fn-dsa-1024",

  // stateful hash-based signature identifier
  LMS: "pq:lms",

  // Web3 identity identifiers
  BTC: "web3:btc",
  ETH: "web3:eth",
  SOL: "web3:sol",
} as const);

/** String union of the known, stable Majik Contact key identifier values. */
export type ContactKeyId =
  (typeof ContactKeyId)[keyof typeof ContactKeyId];

/**
 * Known identifiers plus namespaced identifiers introduced by newer
 * ecosystem versions. Keeping the string extension open allows an older
 * Contact version to preserve keys it does not recognize.
 */
export type ContactKeyIdentifier = ContactKeyId | (string & {});
