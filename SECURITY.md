# Security Model and Input Limits

Majik Contact is a public-identity data model. This document describes the defensive limits applied by the package and the security responsibilities that remain with the integrating application.

## Trust boundary

Treat constructor data, serialized contacts/cards, identity payloads, group metadata, group membership, and photo inputs as untrusted.

The package validates and bounds these inputs before storing, decoding, or exporting them. It does not generate private keys, hold secret key material, sign, verify, perform key agreement, or determine whether a contact is authentic.

A valid-looking contact is not proof of identity. Applications must authenticate the source of a contact and independently verify that its fingerprint and public keys are bound to the expected person or service. Do not use a contact ID, label, fingerprint string, or the presence of a public key as a trust decision.

## Enforced defaults

The exported `SECURITY_LIMITS` object documents the current caps.

| Input | Limit |
|---|---:|
| Contact ID | 256 characters |
| Fingerprint | 512 characters |
| Public keys per contact | 64 |
| One public key | 1 MiB |
| Total public-key bytes per contact | 4 MiB |
| Metadata nesting depth | 8 |
| Metadata properties | 1,024 |
| Metadata values traversed | 4,096 |
| Metadata array length | 256 |
| One metadata string | 16,384 characters |
| Total metadata string content | 256 KiB |
| Group ID | 256 characters |
| Members per group | 10,000 |
| Groups in one set operation | 64 |
| Group description | 4,096 characters |
| Group color | 64 characters |
| Group photo | 5 MiB |

These are conservative model-level caps, not cryptographic key-size rules. Contact remains algorithm-agnostic and preserves future namespaced identifiers. A future release may adjust resource limits in response to real integration requirements.

## Payload and parser protections

- V1/V2 contact and card records must be plain data objects. Accessor properties, custom prototypes, symbol keys, sparse arrays, accessor-backed array entries, duplicate key IDs, malformed IDs, unsupported schema versions, and inconsistent compatibility aliases are rejected.
- Serialized Base64 is length-checked before decoding, then checked for canonical encoding and per-key/aggregate byte limits.
- Live key entries use raw `Uint8Array`. Input buffers and getter results are copied, and the total stored key budget is checked before mutation.
- Metadata is deep-copied as bounded JSON-compatible data. Cycles, accessors, functions, non-finite numbers, unsupported object types, excessive depth/size, and prototype-pollution property names such as `__proto__`, `constructor`, and `prototype` are rejected.
- Mutable metadata is revalidated before contact serialization. Group metadata and photo data are likewise revalidated before group serialization.
- IDs reject control characters and oversized values. Public key bytes remain public identity data; the package does not claim that JavaScript garbage collection securely erases them.

## Photo handling and network safety

Photos are limited to 5 MiB and restricted to supported raster MIME types. SVG is intentionally rejected because it is an active document format that can contain script or external-resource references.

The package no longer fetches a caller-supplied HTTP(S) photo URL. Implicit fetching from a reusable library can expose server-side consumers to SSRF, redirects, DNS rebinding, and unexpected network access. Retrieve remote images in the application using an explicit egress policy, redirect policy, content-type validation, and size limits, then pass the resulting `Blob` or bytes to `setPhoto()`.

Typed-array photo inputs are copied using their exact `byteOffset` and `byteLength`, not the entire backing buffer. Blob conversion checks the declared size before reading and does not install persistent global event handlers.

Asynchronous photo updates are sequenced: a stale conversion cannot overwrite a later update or a subsequent `clearPhoto()`.

## Injection and rendering

Metadata is data, not trusted HTML. Prototype-pollution names are rejected during metadata import, but the package cannot prevent an application from inserting a label, note, group name, or description into an unsafe HTML/SQL/shell/template context.

Render user-controlled text through framework escaping or text-only APIs. Do not use `innerHTML`, evaluate metadata, interpolate it into SQL/shell commands, or treat a stored URL as safe to navigate to. Apply context-specific validation and escaping at the application boundary.

## Memory and availability

Resource caps bound the amount of key, metadata, group-member, and photo data the package accepts. Byte arrays are defensively copied, photo encoders process data in bounded chunks, and asynchronous photo writes cannot resurrect stale state. These measures reduce accidental aliasing and input-driven memory/CPU amplification.

JavaScript does not provide a reliable deterministic memory-zeroization guarantee for ordinary `Uint8Array` objects. Contact stores public keys only, not private or secret key material. The library does not claim to prevent all garbage-collector retention, host-process exhaustion, or memory leaks in integrating applications.

## Reporting

Please report suspected security issues privately to the repository maintainers rather than posting exploit details in a public issue. Include the affected version, runtime, a minimal reproduction, and the observed impact. Do not include private keys, credentials, or real contact data.
