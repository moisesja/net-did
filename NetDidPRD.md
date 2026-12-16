# NetDid — Multi-Method DID Library for .NET

## Product Requirements Definition

**Version**: 1.0
**Date**: March 2026
**License**: Apache 2.0
**Target Runtime**: .NET 10
**Repository**: github.com/moisesja/netdid
**Status**: Implementation-Ready Specification

---

## Table of Contents

1. [Vision & Goals](#1-vision--goals)
2. [Scope & DID Methods](#2-scope--did-methods)
3. [Architecture Overview](#3-architecture-overview)
4. [Cryptographic Key Management](#4-cryptographic-key-management)
5. [DID Method: did:key](#5-did-method-didkey)
6. [DID Method: did:peer](#6-did-method-didpeer)
7. [DID Method: did:webvh](#7-did-method-didwebvh)
8. [DID Method: did:ethr](#8-did-method-didethr)
9. [DID Document Model](#9-did-document-model)
10. [Resolver Architecture](#10-resolver-architecture)
11. [Pluggable Key Management](#11-pluggable-key-management)
12. [W3C DID Test Suite Conformance](#12-w3c-did-test-suite-conformance)
13. [Integration with zcap-dotnet](#13-integration-with-zcap-dotnet)
14. [Monorepo Structure](#14-monorepo-structure)
15. [Testing Strategy](#15-testing-strategy)
16. [Implementation Phases](#16-implementation-phases)
17. [Appendix A: Dual-Identity Design Pattern](#appendix-a-dual-identity-design-pattern)
18. [Appendix B: Specification References](#appendix-b-specification-references)
19. [Appendix C: Glossary](#appendix-c-glossary)

---

## 1. Vision & Goals

### 1.1 Purpose

NetDid is an open-source .NET 10 library that provides a unified, specification-compliant interface for creating, resolving, updating, and deactivating Decentralized Identifiers. Currently implemented: `did:key`, `did:peer`, `did:webvh`, and `did:ethr` — all with their full specified CRUD surface (did:ethr includes on-chain Update/Deactivate and relayed meta-transactions).

The library generates cryptographic keys using well-tested elliptic curve algorithms but delegates key storage and lifecycle management to the consuming application through NetCrypto's pluggable `ICapableKeyStore` interface. This separation ensures that NetDid remains focused on DID operations while allowing developers to integrate their own HSM, vault, or file-based key management solution.

> **Note**: W3C DID Test Suite conformance testing is planned but not yet implemented. The current test suite validates DID document structure, serialization, and method-specific behavior through unit tests.

### 1.2 Design Goals

| Goal                            | Description                                                                                                                                                                                                        |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Spec Compliance**             | 100% compliant with W3C DID Core 1.0 and each method's published specification. No shortcuts, no partial implementations.                                                                                          |
| **W3C Test Suite Pass** _(planned)_ | Every DID method implementation should pass the W3C DID Test Suite conformance categories. Not yet integrated — tracked as a future milestone.                                                                   |
| **Key Generation, Not Storage** | Generate and restore keys across Ed25519, secp256k1, P-256, P-384, P-521, X25519, and BLS12-381 (G1/G2). Storage is the caller's responsibility via `ICapableKeyStore`.                                           |
| **Pluggable Everything**        | Key stores, HTTP clients, Ethereum RPC providers — all injectable.                                                                                                                                                 |
| **Zero Opinions on Frameworks** | No dependency on ASP.NET, no DI container requirement. Pure library with optional DI extensions.                                                                                                                   |
| **Test-Driven**                 | Every public API surface covered by unit tests. Integration tests against real networks (testnets) planned for `did:webvh` and `did:ethr`.                                                                        |
| **zcap-dotnet Compatible**      | Designed to be consumed directly by the zcap-dotnet library for ZCAP-LD signing and verification using DID-resolved keys.                                                                                          |

### 1.3 Non-Goals

- **Key vault implementation**: NetDid does NOT ship a production key store. NetCrypto ships `CapableInMemoryKeyStore` for testing and development only.
- **Verifiable Credentials**: VC issuance/verification is out of scope. NetDid provides the identity layer that VC libraries build on.
- **DID method registration**: NetDid does not run a DID registrar service. It provides the programmatic building blocks.
- **Wallet UI**: No UI components.

---

## 2. Scope & DID Methods

### 2.1 Supported Methods Summary

| Method        | Status          | Spec Status            | Create | Resolve | Update         | Deactivate     | Service Endpoints | Key Types                                              |
| ------------- | --------------- | ---------------------- | ------ | ------- | -------------- | -------------- | ----------------- | ------------------------------------------------------ |
| **did:key**   | ✅ Implemented  | W3C CCG Final          | ✅     | ✅      | ❌ (immutable) | ❌ (immutable) | ❌                | Ed25519, P-256, P-384, P-521, secp256k1, X25519, BLS12-381 G2 |
| **did:peer**  | ✅ Implemented  | DIF v2 (numalgo 0,2,4) | ✅     | ✅      | ❌ (static)    | ❌             | ✅ (numalgo 2,4)  | Ed25519, X25519                                        |
| **did:webvh** | ✅ Implemented | DIF v1.0               | ✅     | ✅      | ✅             | ✅             | ✅                | Ed25519 (required), P-256 (optional)                   |
| **did:ethr**  | ✅ Implemented | ERC-1056 / DIF         | ✅     | ✅      | ✅             | ✅             | ✅                | secp256k1 (primary), Ed25519 (delegate)                |

### 2.2 CRUD Operations Per Method

Each method implements the standard DID CRUD lifecycle, but the mechanics differ significantly:

**did:key** — Create-only. The DID _is_ the key. No network interaction. Resolution is purely algorithmic: decode the multicodec-prefixed key from the DID string, expand into a DID Document deterministically. The DID Document is always derived, never stored.

**did:peer** — Create and resolve locally. Numalgo 0 is equivalent to did:key. Numalgo 2 encodes verification methods and services directly in the DID string using purpose-prefixed multibase keys and JSON-encoded service blocks. Numalgo 4 hashes a full input document into a short-form DID with a long-form for initial exchange. No network interaction for any numalgo.

**did:webvh** — Full CRUD. "did:web + Verifiable History." Each update appends to a JSON Lines log file (`did.jsonl`) hosted at a web URL. The log is a cryptographically chained sequence of DID Document versions, anchored by a Self-Certifying Identifier (SCID) derived from the initial state. Resolution fetches the log and validates the entire chain. The DID can also be consumed as a plain `did:web` by legacy resolvers (backwards compatible). Supports pre-rotation keys, witnesses (did:key DIDs that co-sign updates), and watchers. Every version links back to its predecessor via a hash chain. While pre-rotation is active, every entry MUST explicitly reveal update keys committed by the previous entry; reusing a revealed key is valid but strongly discouraged by v1.0.

**did:ethr** — Full CRUD. Based on the ERC-1056 `EthereumDIDRegistry` smart contract deployed at a well-known address. Any Ethereum address is automatically a valid DID with no registration needed (identity creation is free, and requires no on-chain transaction). Mutations are on-chain transactions: `changeOwner` for ownership transfer (deactivation = transfer to `0x0`), `setAttribute`/`revokeAttribute` for service endpoints and additional keys, `addDelegate`/`revokeDelegate` for time-limited delegate keys — each also available as an ERC-1056 meta-transaction where the identity key signs the operation payload and a funded relayer submits it (the identity owner never needs ETH; both contract generations' nonce schemes are supported via `EthereumNetworkConfig.LegacyNonce`). Transactions are EIP-155-signed through NetCrypto's `IRecoverableDigestSigner` seam, so HSM/key-store-held keys work. Resolution replays contract events (via `eth_getLogs`) to reconstruct the DID Document, at head or at any historical `versionId` / `versionTime`. The network identifier is part of the DID: `did:ethr:0x1:0xabc...` for mainnet, `did:ethr:sepolia:0xabc...` for testnet. Pluggable RPC endpoint means any EVM chain with an ERC-1056 registry works — and `Erc1056Registry.DeployAsync` (vendored official bytecode) deploys one to private chains.

---

## 3. Architecture Overview

### 3.1 Layer Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                    Consumer Applications                     │
│         (zcap-dotnet, TurtleShell PDS, custom apps)         │
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                      NetDid.Core                             │
│                                                              │
│  ┌────────────┐  ┌──────────────┐  ┌─────────────────────┐  │
│  │ IDidMethod │  │ IDidResolver │  │ IKeyGenerator       │  │
│  │            │  │              │  │                     │  │
│  │ + Create() │  │ + Resolve()  │  │ + Generate()        │  │
│  │ + Update() │  │              │  │ + FromPrivateKey()   │  │
│  │ + Deact()  │  │              │  │ + FromPublicKey()    │  │
│  └─────┬──────┘  └──────┬───────┘  └──────────┬──────────┘  │
│        │                │                      │             │
│  ┌─────▼────────────────▼──────────────────────▼──────────┐  │
│  │              DID Document Model                         │  │
│  │  DidDocument, VerificationMethod, Service,              │  │
│  │  VerificationRelationshipEntry, Did, DidUrl             │  │
│  └─────────────────────────────────────────────────────────┘  │
│                                                              │
│  ┌─────────────────────────────────────────────────────────┐  │
│  │              Cryptographic Primitives                    │  │
│  │  Ed25519, X25519, P-256, P-384, P-521, secp256k1, BLS  │  │
│  │  BBS+ Signatures, Multicodec, Multibase                 │  │
│  └─────────────────────────────────────────────────────────┘  │
│                                                              │
│  ┌─────────────────────────────────────────────────────────┐  │
│  │              Key Management Abstraction                  │  │
│  │  ISigner, ICapableKeyStore (pluggable), KeyPair, KeyType │  │
│  └─────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│                   Method Implementations                      │
│                                                               │
│  ┌───────────┐ ┌───────────┐ ┌───────────┐                   │
│  │ NetDid.   │ │ NetDid.   │ │ NetDid.   │                   │
│  │ Method.   │ │ Method.   │ │ Method.   │                   │
│  │ Key       │ │ Peer      │ │ WebVH     │                   │
│  └───────────┘ └───────────┘ └───────────┘                   │
│                                                               │
│  ┌─────────────┐ ┌──────────────────────────────────────┐    │
│  │ NetDid.     │ │ NetDid.Extensions.DependencyInjection│    │
│  │ Method.     │ │ (optional Microsoft.Extensions.DI)   │    │
│  │ Ethr        │ └──────────────────────────────────────┘    │
│  └─────────────┘                                              │
│                                                               │
│  ┌──────────────────────────────────────────────────────┐    │
│  │ NetDid.TestSuite.W3C                                  │    │
│  │ (W3C DID Test Suite conformance harness & fixtures)   │    │
│  └──────────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────────┘
```

### 3.2 Core Interfaces

```csharp
/// The unified interface every DID method implements.
public interface IDidMethod
{
    /// Method name (e.g., "key", "peer", "webvh", "ethr")
    string MethodName { get; }

    /// Which CRUD operations this method supports.
    DidMethodCapabilities Capabilities { get; }

    /// Discovery surface (ND-E1): which KeyType values this method accepts as input keys
    /// when creating a new DID. Wallets and other tooling use this to pick a key type
    /// without having to construct a DidCreateOptions first. Default: empty.
    IReadOnlyList<KeyType> SupportedKeyTypes => Array.Empty<KeyType>();

    /// Discovery surface (ND-E1): whether this method exposes a recovery surface.
    /// When true, RecoveryMaterialSpec MUST be non-null (validated at DidManager
    /// registration time). Default: false. The concrete recovery API per category
    /// is co-designed with ND-E9.
    bool SupportsRecovery => false;

    /// Discovery surface (ND-E1): introspection shape for the recovery material this method
    /// emits and consumes. Non-null iff SupportsRecovery is true. Default: null.
    RecoveryMaterialSpec? RecoveryMaterialSpec => null;

    /// Create a new DID and return the DID Document + any artifacts (log entries, DNS packets, etc.)
    Task<DidCreateResult> CreateAsync(DidCreateOptions options, CancellationToken ct = default);

    /// Resolve a DID to its DID Document.
    Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default);

    /// Update an existing DID's document (throws NotSupportedException for immutable methods).
    Task<DidUpdateResult> UpdateAsync(string did, DidUpdateOptions options, CancellationToken ct = default);

    /// Deactivate a DID (throws NotSupportedException for immutable methods).
    Task<DidDeactivateResult> DeactivateAsync(string did, DidDeactivateOptions options, CancellationToken ct = default);
}

/// Introspection shape for recovery material. Concrete payload schemas per method
/// are defined by the recovery API (ND-E9). ND-E1 ships only this shape so consumers
/// can interrogate registered methods without taking a dependency on per-method types.
public sealed record RecoveryMaterialSpec(string Kind, int SchemaVersion, string Encoding);

[Flags]
public enum DidMethodCapabilities
{
    None = 0,
    Create = 1,
    Resolve = 2,
    Update = 4,
    Deactivate = 8,
    ServiceEndpoints = 16,
    /// The method maintains an append-only history of versions. When set, callers may
    /// opt into receiving the parsed history via DidResolutionOptions.IncludeLog.
    History = 32,
    /// The method resolves positive log ordinals supplied in DidResolutionOptions.VersionNumber.
    VersionNumber = 64
}

/// Standalone resolver interface for consumers who only need to resolve, not create.
public interface IDidResolver
{
    Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default);
    bool CanResolve(string did);

    /// Whether this resolver honors an ordinal for the given DID.
    bool SupportsVersionNumber(string did) => false;
}
```

Registered methods advertise ordinal support with `DidMethodCapabilities.VersionNumber`.
A standalone resolver that implements ordinal selection overrides
`IDidResolver.SupportsVersionNumber(did)` for supported DIDs. A decorator that forwards
resolution to an ordinal-capable resolver also forwards this capability and the original
resolution options. The interface defaults to false. A DID URL ordinal request through a
decorator that leaves the default in place returns `invalidOptions`.

### 3.3 Result Types

```csharp
public sealed record DidCreateResult
{
    public required DidDocument DidDocument { get; init; }
    public required Did Did { get; init; }
    public DidDocumentMetadata? Metadata { get; init; }

    /// Method-specific artifacts (e.g., did.jsonl content for webvh, tx hash for ethr)
    public IReadOnlyDictionary<string, object>? Artifacts { get; init; }
}

public sealed record DidResolutionResult
{
    public required DidDocument? DidDocument { get; init; }
    public required DidResolutionMetadata ResolutionMetadata { get; init; }
    public DidDocumentMetadata? DocumentMetadata { get; init; }

    /// Method-specific artifacts produced during resolution. Populated only when
    /// explicitly requested (e.g. DidResolutionOptions.IncludeLog for did:webvh).
    /// Methods without artifacts leave this null.
    public IReadOnlyDictionary<string, object>? Artifacts { get; init; }
}

public sealed record DidResolutionMetadata
{
    public string? Error { get; init; }  // "notFound", "invalidDid", "methodNotSupported", etc.
    public string? ContentType { get; init; }
    public DateTimeOffset? Retrieved { get; init; }
    public IReadOnlyDictionary<string, object>? AdditionalProperties { get; init; }
}

public sealed record DidDocumentMetadata
{
    public DateTimeOffset? Created { get; init; }
    public DateTimeOffset? Updated { get; init; }
    public bool? Deactivated { get; init; }
    public string? VersionId { get; init; }
    public string? Scid { get; init; }
    public int? VersionNumber { get; init; }
    public string? NextVersionId { get; init; }
    public string? NextUpdate { get; init; }
    public IReadOnlyList<string>? EquivalentId { get; init; }
    public string? CanonicalId { get; init; }
}

public sealed record DidUpdateResult
{
    public required DidDocument DidDocument { get; init; }
    public IReadOnlyDictionary<string, object>? Artifacts { get; init; }

    /// Whether the update changed the method's authorization material (did:webvh:
    /// updateKeys / nextKeyHashes / witness config). did:webvh keeps update
    /// authority in the log parameters, not the DID Document, so a method-agnostic caller
    /// reading back DidDocument cannot otherwise distinguish a document edit from a key
    /// rotation. Defaults to Unknown so absence of evidence fails closed: a caller enforcing
    /// a document-only postcondition must require Unchanged (never treat "not reported" as
    /// "confirmed unchanged"). Deliberately coarse: a policy-only change (witness /
    /// pre-rotation commitments) also reports Changed — use UpdateKeyChange /
    /// RevealedUpdateKeys / EffectiveUpdateKeys to reason about key rotation specifically
    /// (issues #91, #98).
    public AuthorizationChangeStatus AuthorizationChange { get; init; }

    /// Whether the effective set of authorized update keys changed (did:webvh: effective
    /// updateKeys, compared order-insensitively before vs. after). Policy-only changes do
    /// not trip this. Defaults to Unknown (fail closed); did:webvh reports Changed or
    /// Unchanged even when the resulting state keeps key pre-rotation active, because both
    /// effective updateKeys sets are known. Changed does not imply the old key
    /// lost authority (updates can add keys, including unexpected ones): an exclusive
    /// key-rotation postcondition is UpdateKeyChange == Changed AND the appropriate complete
    /// key evidence set-equals the intended set. (issues #91, #98)
    public AuthorizationChangeStatus UpdateKeyChange { get; init; }

    /// The complete public-key set eligible to authorize the log entry JUST APPENDED
    /// (multibase). When prior commitments do not govern this entry, this is the prior effective
    /// updateKeys set (including an ordinary entry that activates pre-rotation for its successor).
    /// When prior commitments do govern it, this is the current entry's explicit updateKeys set
    /// after every member has been validated against those commitments. This does not mean every
    /// listed key signed: a valid update proof needs only one eligible update key. Do not coalesce
    /// this with EffectiveUpdateKeys as a generic post-change set; the properties answer different
    /// current-entry and next-entry questions. null = the method
    /// does not report the evidence (fail closed). Consumers enforcing an exclusive
    /// authorization postcondition must compare the complete set for equality; membership
    /// alone accepts unexpected additional keys. (issue #98)
    public IReadOnlyList<string>? RevealedUpdateKeys { get; init; }

    /// The public keys authorized to sign the NEXT log entry (update or deactivation) —
    /// for did:webvh, the effective updateKeys of the new latest entry (multibase). NOT the
    /// keys that authorized this update (that was the previous effective set). null = the
    /// method does not report it (fail closed); did:webvh reports null whenever the resulting
    /// state keeps key pre-rotation active, since under pre-rotation the next entry is authorized by
    /// its own pre-committed updateKeys (nextKeyHashes preimages) and the driver cannot
    /// derive the next signer list from the parameter-level evidence it has — nextKeyHashes
    /// are hashes, not keys. An entry that sets nextKeyHashes to [] ends pre-rotation after
    /// that entry and restores concrete next-entry key evidence. empty = no keys authorized (DID frozen — explicitly
    /// permitted by did:webvh v1.0). For an exclusive rotation, compare the complete set
    /// against the intended post-rotation set; membership checks alone accept unexpected
    /// extra keys. (issue #91)
    public IReadOnlyList<string>? EffectiveUpdateKeys { get; init; }
}

/// Tri-state so that a method which does not evaluate change evidence fails closed.
public enum AuthorizationChangeStatus { Unknown = 0, Unchanged, Changed }

public sealed record DidDeactivateResult
{
    public required bool Success { get; init; }
    public IReadOnlyDictionary<string, object>? Artifacts { get; init; }
}

/// Base class for resolution options. Method-specific option types inherit from this.
public record DidResolutionOptions
{
    /// The preferred Media Type for the DID Document representation.
    /// Supported values:
    ///   - "application/did+ld+json" (default) — JSON-LD representation, includes @context
    ///   - "application/did+json"              — plain JSON representation, @context omitted
    /// Affects both the serialized output and the contentType in DidResolutionMetadata.
    public string Accept { get; init; } = "application/did+ld+json";

    /// W3C DID Core §7.2 query parameters — passed through by the dereferencer.
    /// Methods that do not support versioned resolution ignore these.
    public string? VersionId { get; init; }
    public string? VersionTime { get; init; }

    /// A positive log-entry ordinal for methods that support ordinal selection.
    /// Supply it without VersionId or VersionTime.
    public int? VersionNumber { get; init; }

    /// When true, methods advertising DidMethodCapabilities.History populate
    /// DidResolutionResult.Artifacts with the parsed log (e.g. did:webvh exposes
    /// the UTF-8 did.jsonl content under "did.jsonl" and the parsed entries under
    /// "log.entries"). Methods without history ignore this flag. Default: false.
    public bool IncludeLog { get; init; } = false;
}

/// Base class for create options. Each DID method defines its own derived type.
public abstract record DidCreateOptions;

/// Base class for update options. Each DID method defines its own derived type.
public abstract record DidUpdateOptions;

/// Base class for deactivate options. Each DID method defines its own derived type.
public abstract record DidDeactivateOptions;
```

### 3.4 Architectural Patterns

| Pattern             | Usage                                                                                                                        |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Strategy**        | Each DID method is an `IDidMethod` strategy. The `DidMethodRegistry` selects the correct one based on the DID string prefix. |
| **Factory**         | `IKeyGenerator` implementations are factories for key pairs per curve type.                                                  |
| **Adapter**         | External dependencies (HTTP for did:webvh log fetch, Ethereum JSON-RPC) are wrapped behind interfaces for testability.       |
| **Decorator**       | Caching DID resolver wraps any `IDidResolver` with LRU + TTL cache.                                                          |
| **Composite**       | `CompositeDidResolver` aggregates multiple method-specific resolvers into a single `IDidResolver`.                           |
| **Template Method** | Base class `DidMethodBase` provides shared validation logic; each method overrides the method-specific steps.                |

### 3.5 Error Handling Strategy

NetDid defines a hierarchy of exception types for programmatic error handling. All NetDid exceptions derive from a common base:

```csharp
/// Base exception for all NetDid errors.
public class NetDidException : Exception
{
    public NetDidException(string message, Exception? inner = null) : base(message, inner) { }
}

/// The DID string is syntactically invalid (malformed, wrong prefix, bad encoding).
public class InvalidDidException : NetDidException
{
    public string Did { get; }
    public InvalidDidException(string did, string message) : base(message) => Did = did;
}

/// The DID method is not registered or supported by this resolver/method registry.
public class MethodNotSupportedException : NetDidException
{
    public string MethodName { get; }
    public MethodNotSupportedException(string method)
        : base($"DID method '{method}' is not supported.") => MethodName = method;
}

/// The requested CRUD operation is not supported by this DID method
/// (e.g., Update on did:key).
public class OperationNotSupportedException : NetDidException
{
    public string MethodName { get; }
    public string Operation { get; }
    public OperationNotSupportedException(string method, string operation)
        : base($"Method '{method}' does not support '{operation}'.") =>
        (MethodName, Operation) = (method, operation);
}

/// A resolution attempt failed (network error, malformed response, DID not found).
public class DidResolutionException : NetDidException
{
    public string Did { get; }
    public string ErrorCode { get; } // "notFound", "invalidDid", "deactivated", etc.
    public DidResolutionException(string did, string errorCode, string message, Exception? inner = null)
        : base(message, inner) => (Did, ErrorCode) = (did, errorCode);
}

/// Cryptographic verification failed (invalid signature, broken hash chain, etc.).
public class CryptoVerificationException : NetDidException
{
    public CryptoVerificationException(string message, Exception? inner = null) : base(message, inner) { }
}

/// A DID log chain is invalid (did:webvh hash chain break, unauthorized update key, etc.).
public class LogChainValidationException : CryptoVerificationException
{
    public int FailedAtVersion { get; }
    public LogChainValidationException(int version, string message)
        : base(message) => FailedAtVersion = version;
}

/// An Ethereum RPC or contract interaction failed (did:ethr).
public class EthereumInteractionException : NetDidException
{
    public EthereumInteractionException(string message, Exception? inner = null) : base(message, inner) { }
}
```

Method implementations return error codes via `DidResolutionMetadata.Error` for non-exceptional resolution failures (e.g., `"notFound"`, `"deactivated"`), following the W3C DID Core resolution contract. Exceptions are reserved for infrastructure failures, invalid inputs, and programming errors.

### 3.6 DidMethodBase

```csharp
/// Base class providing shared validation and routing for DID method implementations.
/// Each method overrides the abstract methods for method-specific logic.
public abstract class DidMethodBase : IDidMethod, IDidResolver
{
    public abstract string MethodName { get; }
    public abstract DidMethodCapabilities Capabilities { get; }

    /// Each driver MUST declare the set of KeyType values it accepts as input keys.
    /// Abstract (not defaulted) because silently advertising an empty supported set
    /// would lead to wallets and tooling skipping a method that actually works.
    public abstract IReadOnlyList<KeyType> SupportedKeyTypes { get; }

    /// Default: false. Override and provide a non-null RecoveryMaterialSpec to opt in.
    public virtual bool SupportsRecovery => false;
    public virtual RecoveryMaterialSpec? RecoveryMaterialSpec => null;

    public async Task<DidCreateResult> CreateAsync(DidCreateOptions options, CancellationToken ct = default)
    {
        if (!Capabilities.HasFlag(DidMethodCapabilities.Create))
            throw new OperationNotSupportedException(MethodName, "Create");
        return await CreateCoreAsync(options, ct);
    }

    public async Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default)
    {
        if (!DidParser.IsValid(did))
            return DidResolutionResult.InvalidDid(did);
        var method = DidParser.ExtractMethod(did);
        if (method != MethodName)
            return DidResolutionResult.MethodNotSupported(did);
        if (options?.VersionNumber is not null && !Capabilities.HasFlag(DidMethodCapabilities.VersionNumber))
            return DidResolutionResult.InvalidOptions(did);
        return await ResolveCoreAsync(did, options, ct);
    }

    public async Task<DidUpdateResult> UpdateAsync(string did, DidUpdateOptions options, CancellationToken ct = default)
    {
        if (!Capabilities.HasFlag(DidMethodCapabilities.Update))
            throw new OperationNotSupportedException(MethodName, "Update");
        return await UpdateCoreAsync(did, options, ct);
    }

    public async Task<DidDeactivateResult> DeactivateAsync(string did, DidDeactivateOptions options, CancellationToken ct = default)
    {
        if (!Capabilities.HasFlag(DidMethodCapabilities.Deactivate))
            throw new OperationNotSupportedException(MethodName, "Deactivate");
        return await DeactivateCoreAsync(did, options, ct);
    }

    public bool CanResolve(string did) => DidParser.ExtractMethod(did) == MethodName;

    public bool SupportsVersionNumber(string did) =>
        CanResolve(did) && Capabilities.HasFlag(DidMethodCapabilities.VersionNumber);

    protected abstract Task<DidCreateResult> CreateCoreAsync(DidCreateOptions options, CancellationToken ct);
    protected abstract Task<DidResolutionResult> ResolveCoreAsync(string did, DidResolutionOptions? options, CancellationToken ct);
    protected virtual Task<DidUpdateResult> UpdateCoreAsync(string did, DidUpdateOptions options, CancellationToken ct)
        => throw new OperationNotSupportedException(MethodName, "Update");
    protected virtual Task<DidDeactivateResult> DeactivateCoreAsync(string did, DidDeactivateOptions options, CancellationToken ct)
        => throw new OperationNotSupportedException(MethodName, "Deactivate");
}
```

### 3.7 Method Discovery Surface (ND-E1, issue #36)

`IDidMethod` exposes three properties that let wallets and other tooling interrogate a
registered method without constructing options or hardcoding a `switch (methodName)`:

| Property              | Type                          | Default | Purpose                                                                                |
| --------------------- | ----------------------------- | ------- | -------------------------------------------------------------------------------------- |
| `SupportedKeyTypes`   | `IReadOnlyList<KeyType>`      | `[]`    | The set of `KeyType` values the method accepts as input keys when creating a DID.      |
| `SupportsRecovery`    | `bool`                        | `false` | Whether the method exposes a recovery surface (concrete API per ND-E9 / issue #44).    |
| `RecoveryMaterialSpec`| `RecoveryMaterialSpec?`       | `null`  | Envelope shape (`Kind`, `SchemaVersion`, `Encoding`) of recovery material.             |

**Default interface implementations** keep the additions non-breaking for any
out-of-tree class that implements `IDidMethod` directly. **`DidMethodBase` overrides
`SupportedKeyTypes` as abstract** so every driver in this repo must declare its
accepted set explicitly — silently advertising an empty set would cause wallets to
skip a method that actually works.

**Registration invariant.** `DidManager` validates at construction time that any
registered method with `SupportsRecovery == true` returns a non-null
`RecoveryMaterialSpec`. The invariant fails fast with `InvalidOperationException`
rather than letting a misconfigured driver be discovered at recovery time.

**Per-method declared values:**

| Method        | `SupportedKeyTypes`                                                                | `SupportsRecovery` | `RecoveryMaterialSpec` |
| ------------- | ---------------------------------------------------------------------------------- | ------------------ | ---------------------- |
| `did:key`     | All seven `KeyType` enum members (multicodec-driven)                               | `false` *          | `null` *               |
| `did:peer`    | All seven `KeyType` enum members (numalgo 0/2 multicodec, numalgo 4 arbitrary VMs) | `false` *          | `null` *               |
| `did:webvh`   | `[Ed25519]` (hardcoded update-key requirement)                                     | `false` *          | `null` *               |

\* ND-E9 (issue #44) will define the concrete recovery category and material spec
for each method.

---

## 4. Cryptographic Key Management

> **Architecture note (v2.0.0): cryptography is externalized.** As of v2.0.0, NetDid contains
> **no cryptographic primitives, signers, key models, JWK conversion, KDF, BBS, JCS, or native
> code**. All of it is provided by the **[NetCrypto](https://github.com/OpaqAI/crypto-dotnet)**
> package and consumed through NetDid's DID-method APIs:
>
> - **NetCrypto** (`NetCrypto` namespace) supplies `KeyType`, `KeyTypeExtensions`,
>   `IKeyGenerator`/`DefaultKeyGenerator`, `ISigner`/`KeyPairSigner`/`KeyInstanceSigner`,
>   `ICryptoProvider`/`DefaultCryptoProvider`, `IBbsCryptoProvider`/`DefaultBbsCryptoProvider`
>   (+ the native BBS payload, transitively), `EcPointValidator`, `EcdsaSignatureFormat`,
>   `ConcatKdf`, `JwkConverter`, `ICapableKeyStore`/`CapableInMemoryKeyStore`, `KeyPair`/`StoredKeyInfo`/
>   `PublicKeyReference`. Register them with `services.AddNetCrypto()`.
> - **NetCid** supplies multiformats (`Multibase`/`Multicodec`/`Multihash`/`Multikey`) and the
>   `JcsCanonicalizer` (RFC 8785) used for SCID/entryHash computation.
> - **DataProofsDotnet** supplies the conformant `eddsa-jcs-2022` Data Integrity cryptosuite
>   (`EddsaJcs2022Cryptosuite`, `DataIntegrityProof`, `PublicKeyMaterial`,
>   `ProofVerificationResult`) used by `did:webvh` log/witness proofs.
>
> The type names, signatures, algorithms, and key-type/multicodec tables below remain accurate —
> only their **namespace and owning package** moved from `NetDid.Core[.Crypto]` to `NetCrypto`
> (and the Data Integrity engine to DataProofsDotnet). NetDid keeps only DID-method logic, the
> `did:key` proof-signer parser (anti-spoof), and the multicodec ↔ key-type mapping.

### 4.1 Supported Key Types

| Key Type         | Algorithm      | Multicodec Prefix                   | Usage                                                                                          |
| ---------------- | -------------- | ----------------------------------- | ---------------------------------------------------------------------------------------------- |
| **Ed25519**      | EdDSA          | `0xed` (public), `0x8026` (private) | Signing, verification. Required by did:webvh.                                                  |
| **X25519**       | ECDH           | `0xec` (public)                     | Key agreement only. Used in did:peer and did:key.                                              |
| **P-256**        | ECDSA (ES256)  | `0x8024` (public)                   | Signing, verification. Optional in did:webvh, supported in did:key.                            |
| **P-384**        | ECDSA (ES384)  | `0x8124` (public)                   | Signing, verification. Supported in did:key. Common in government/enterprise contexts.         |
| **P-521**        | ECDSA (ES512)  | `0x1202` (public)                   | Signing, verification, ECDH. Supported in did:key. Hashes with SHA-512; coord length 66 bytes. |
| **secp256k1**    | ECDSA (ES256K) | `0xe7` (public)                     | Signing, verification. Required by did:ethr.                                                   |
| **BLS12-381 G1** | BBS (BLS)      | `0xea` (public)                     | BBS+ signature verification (short signatures). Used in did:key.                               |
| **BLS12-381 G2** | BBS (BLS)      | `0xeb` (public)                     | BBS+ signing, selective disclosure, ZKPs. Primary curve for BBS+ credentials. Used in did:key. |

`did:key` and `did:peer:0` creation check public-key lengths for every supported key type and
validate NIST, secp256k1, and BLS12-381 points. Validation checks both coordinates of an
uncompressed SEC1 point before compressing it for the DID. Malformed embedded keys in `did:key`,
`did:peer:0`, and `did:peer:2` resolve as `invalidDid`.

BLS12-381 public keys embedded in those DID forms must be canonical compressed points in the
prime-order subgroup and must exclude the identity. Creation and resolution validate those keys
through NetCrypto's native blst backend. The `Nethermind.Crypto.Bls` 1.0.5 package supplies blst
for `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`, and `win-x64`. A dependency load or
initialization failure during resolution returns `internalError` with a diagnostic message.

### 4.2 Key Generator Interface

```csharp
public interface IKeyGenerator
{
    /// Generate a new random key pair for the given key type.
    KeyPair Generate(KeyType keyType);

    /// Restore a key pair from an existing private key.
    KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey);

    /// Create a public-only key reference from a public key.
    PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey);

    /// Derive an X25519 key agreement key from an Ed25519 key pair.
    KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair);
}

public sealed class KeyPair
{
    public required KeyType KeyType { get; init; }
    public required byte[] PublicKey { get; init; }
    public required byte[] PrivateKey { get; init; }

    /// The multicodec-prefixed, multibase-encoded public key (e.g., "z6Mkf...")
    public string MultibasePublicKey => MultibaseEncoder.Encode(MulticodecEncoder.Prefix(KeyType, PublicKey));

    /// JWK representation of the public key
    public JsonWebKey ToPublicJwk() => JwkConverter.ToPublicJwk(this);

    /// JWK representation of the key pair (includes private key material)
    public JsonWebKey ToPrivateJwk() => JwkConverter.ToPrivateJwk(this);
}

public enum KeyType
{
    Ed25519,
    X25519,
    P256,
    P384,
    Secp256k1,
    Bls12381G1,
    Bls12381G2
}
```

### 4.3 Cryptographic Signing & Verification Interface

```csharp
public interface ICryptoProvider
{
    // --- Signing — DER-encoded NIST ECDSA, back-compat default ---
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);

    // --- Verification of the back-compat DER format ---
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    // --- Format-aware ECDSA sign/verify: DER for X.509/CMS, IeeeP1363 for JOSE/JWS/COSE/WebAuthn ---
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format);
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format);

    // --- Key Agreement (X25519 ECDH + HKDF-SHA256, convenience wrapper) ---
    byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);

    // --- Raw ECDH (X25519, P-256, P-384, P-521): returns the unprocessed shared secret "Z" ---
    // The caller is responsible for applying its own KDF (Concat KDF, HKDF, KMAC). Use this
    // when building JOSE ECDH-ES / ECDH-1PU, DIDComm encryption, or any other protocol that
    // mandates its own derivation policy.
    byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);
}
```

**ECDSA signature format**: NIST-curve ECDSA (P-256, P-384, P-521) signatures default to ASN.1 / DER — the format expected by X.509, CMS, and generic DID proofs. JOSE / JWS / JWE / COSE / WebAuthn consumers should pass `EcdsaSignatureFormat.IeeeP1363` to get a fixed-width R‖S concatenation (64, 96, or 132 bytes). secp256k1 signatures are always 64-byte compact (already P1363); EdDSA and BLS ignore the format parameter.

**Concat KDF**: `NetCrypto.ConcatKdf.DeriveKey(sharedSecret, algorithmId, partyUInfo, partyVInfo, suppPubInfo, suppPrivInfo, keyDataLen)` implements the NIST SP 800-56A §5.8.1 Concat KDF with SHA-256, exactly as bound by RFC 7518 §4.6 for JOSE ECDH-ES. Pair it with `DeriveSharedSecret` to derive a content encryption key from a raw `Z`. For ECDH-1PU (draft-madden-jose-ecdh-1pu), pass `Ze ‖ Zs` as the shared secret and append the AEAD authentication tag after the keydatalen bytes in `suppPubInfo`. Length-prefixing is added internally for `algorithmId`/`partyUInfo`/`partyVInfo`; `suppPubInfo` and `suppPrivInfo` pass through verbatim. Counter mode is supported (any `keyDataLen > 32` exercises it). Validated against the RFC 7518 Appendix C worked example.

**Invalid-curve defense**: `JwkConverter.ExtractPublicKey` validates that any `"EC"` JWK's `(x, y)` coordinates actually lie on the stated curve before returning, and the same check runs inside `DefaultCryptoProvider.ImportEcPublicKey` / `DecompressEcPoint`. This is the RFC 7518 §6.2.2 requirement — without it, consumers doing `ExtractPublicKey → DeriveSharedSecret` would be vulnerable to the Antipa-style invalid-curve attack. Centralizing the check in NetCrypto means every downstream SSI library inherits the protection automatically. The validation logic is also exposed as `NetCrypto.EcPointValidator.EnsureOnCurve(KeyType, x, y)` for callers that import keys outside the JWK pipeline.

> **Note**: `ICryptoProvider.Sign` is a low-level primitive used internally by `KeyPairSigner`. Application code and DID method implementations should use `ISigner.SignAsync()` instead, which works with both in-memory keys and HSM-backed keys.

> **Note on `DeriveSharedSecret`**: Returns the raw ECDH shared secret with no derivation applied — 32 bytes for X25519 and P-256, 48 bytes for P-384. JOSE / DIDComm consumers MUST run the result through a NIST SP 800-56A-conformant KDF (e.g. Concat KDF per RFC 7518 §4.6) before using it as a content encryption key. Non-ECDH key types (Ed25519, secp256k1, BLS12-381) throw `ArgumentException`.

### 4.3.1 ISigner — The Operational Signing Interface

DID method implementations need exactly two things from a key: the **public key** (for building DID documents, deriving addresses, computing SCIDs) and the ability to **sign data**. They never need raw private key bytes. `ISigner` captures this contract:

```csharp
/// The signing interface used by all DID method implementations.
/// Abstracts away whether the private key is in-memory or in a secure enclave.
public interface ISigner
{
    KeyType KeyType { get; }

    /// The public key bytes (always available, even for HSM-backed signers).
    ReadOnlyMemory<byte> PublicKey { get; }

    /// The multicodec-prefixed, multibase-encoded public key (e.g., "z6Mkf...")
    string MultibasePublicKey { get; }

    /// Sign data. For HSM-backed signers, this delegates to the secure enclave
    /// without the private key ever leaving the device.
    Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default);
}
```

Two implementations are provided. `KeyPairSigner` wraps a raw `KeyPair` (simple path):

```csharp
/// Wraps a raw KeyPair for in-memory signing (simple path).
public sealed class KeyPairSigner : ISigner
{
    private readonly KeyPair _keyPair;
    private readonly ICryptoProvider _crypto;

    public KeyPairSigner(KeyPair keyPair, ICryptoProvider crypto)
    {
        _keyPair = keyPair;
        _crypto = crypto;
    }

    public KeyType KeyType => _keyPair.KeyType;
    public ReadOnlyMemory<byte> PublicKey => _keyPair.PublicKey;
    public string MultibasePublicKey => _keyPair.MultibasePublicKey;

    public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        var sig = _crypto.Sign(_keyPair.KeyType, _keyPair.PrivateKey, data.Span);
        return Task.FromResult(sig);
    }
}

```

`KeyInstanceSigner` (secure path) is the signer NetCrypto's `CapableInMemoryKeyStore` returns from
`ICapableKeyStore.CreateSignerAsync(alias, instanceId, algorithm)`; a third-party store may return its
own `ISigner`. It signs through the store, so the private key never leaves it, and it is bound to one key
instance: after the alias is deleted and re-created, it throws `KeyNotFoundException` instead of signing
with the new key. A secp256k1 `KeyInstanceSigner` is also an `IRecoverableDigestSigner`, which did:ethr
writes take; `CreateSignerAsync` is typed `ISigner`, so cast it. NetCrypto owns both types; see its README and CHANGELOG (2.0.0 removed the alias-only
`IKeyStore`/`InMemoryKeyStore`/`KeyStoreSigner`).

**Why ISigner exists**: Without it, every DID method option type would need a `KeyPair` property — which forces callers to extract private key bytes and passes them across API boundaries. This makes HSM, Azure Key Vault, AWS KMS, and hardware authenticator integrations impossible, since those systems never expose private key material. With `ISigner`, the method implementation calls `signer.SignAsync(data)` without knowing or caring whether the key is in-memory or in a hardware enclave.

```csharp
// Simple path — raw key pair:
ISigner simpleSigner = new KeyPairSigner(keyPair, cryptoProvider);

// HSM path — key never leaves the vault, and the signer is bound to one key instance:
var info = await keyStore.GetInfoAsync("my-update-key");
ISigner storeSigner = await keyStore.CreateSignerAsync(
    "my-update-key", info!.InstanceId, KeyStoreAlgorithms.Ed25519);
```

/// BBS+ signature operations (multi-message, selective disclosure, ZKPs).
/// Separated from ICryptoProvider because BBS+ has a fundamentally different
/// signing model: it operates over an ordered set of messages rather than
/// a single byte span, and supports proof derivation for selective disclosure.
public interface IBbsCryptoProvider
{
/// Sign an ordered set of messages using a BLS12-381 G2 private key.
/// Returns a BBS+ signature over all messages.
byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages);

    /// Verify a BBS+ signature against the full set of messages.
    bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages);

    /// Derive a zero-knowledge proof that selectively discloses only the messages
    /// at the specified indices, without revealing the original signature.
    /// The nonce prevents proof replay.
    byte[] DeriveProof(
        ReadOnlySpan<byte> publicKey,
        byte[] signature,
        IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> nonce);

    /// Verify a derived proof against the revealed messages.
    /// totalMessageCount is needed because the proof hides unrevealed messages.
    bool VerifyProof(
        ReadOnlySpan<byte> publicKey,
        byte[] proof,
        IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices,
        int totalMessageCount,
        ReadOnlySpan<byte> nonce);

}

````

### 4.4 Implementation Notes

- **Ed25519**: Use `System.Security.Cryptography` (.NET 10 has native Ed25519 support) or `NSec.Cryptography` as fallback for older targets.
- **X25519**: Same as Ed25519 — native in .NET 10 via `ECDiffieHellman` with `Curve25519`, or `NSec`.
- **P-256**: `System.Security.Cryptography.ECDsa` with `ECCurve.NamedCurves.nistP256`.
- **P-384**: `System.Security.Cryptography.ECDsa` with `ECCurve.NamedCurves.nistP384`. Native .NET support, no third-party dependency needed.
- **secp256k1**: `System.Security.Cryptography.ECDsa` with explicit curve parameters (secp256k1 is not a named curve in .NET), or `NBitcoin.Secp256k1` for a battle-tested implementation with Ethereum-compatible signing (recoverable signatures with v, r, s).
- **BLS12-381 (G1/G2)**: No native .NET support. Uses `Nethermind.Crypto.Bls` v1.0.5 (C# wrapper around the Supranational `blst` library, Apache 2.0). The `blst` library is the most widely deployed and audited BLS12-381 implementation (used by Ethereum 2.0 consensus clients). Nethermind exposes full pairing primitives: `SecretKey` (keygen, import/export), `P1`/`P2` (point operations, hash-to-curve, sign), `P1Affine`/`P2Affine` (decode, group check, compress), `Pairing` (aggregate, commit, final verify), `Scalar` (field arithmetic), and `PT` (Miller loop, final exponentiation). Key generation uses `SecretKey.Keygen(ikm)` for G1 and `P2.Generator().Mult(scalar)` for G2 (since P2 lacks `FromSk()`). Signature verification uses `Pairing.Aggregate` + `Pairing.Commit` + `Pairing.FinalVerify` with DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`.
- **BBS+ Signatures**: Provided by **NetCrypto** (`IBbsCryptoProvider`/`DefaultBbsCryptoProvider`) via a Rust FFI shim (the `zkryptium-ffi` crate in the [crypto-dotnet](https://github.com/OpaqAI/crypto-dotnet) repository) wrapping the [zkryptium](https://github.com/Cybersecurity-LINKS/zkryptium) crate (Apache 2.0, IETF draft-irtf-cfrg-bbs-signatures-10, BLS12-381-SHA-256 ciphersuite). The shim compiles to a `cdylib` consumed via .NET `[LibraryImport]` P/Invoke; the per-RID native binaries flow into NetDid transitively through the NetCrypto NuGet package (no build step in this repository). BBS+ keys use the same BLS12-381 scalar field as BLS keys (SK: 32 bytes, PK: 96 bytes G2 point), generated via the BBS+-specific `KeyGen` algorithm from the IETF draft. Signatures are 80 bytes; selective-disclosure proofs are variable-length.
- **JCS (JSON Canonicalization Scheme)**: Required for `eddsa-jcs-2022` Data Integrity Proofs used by did:webvh. Implements RFC 8785 deterministic JSON serialization. Use a custom implementation or port — no widely-adopted .NET library exists. The canonicalization must handle Unicode normalization, number serialization (IEEE 754 double), and property ordering as specified by RFC 8785.

### 4.5 Multicodec & Multibase

The library includes encoding/decoding utilities compliant with the Multiformats specifications:

```csharp
public static class MulticodecEncoder
{
    /// Prefix raw public key bytes with the multicodec varint for the given key type.
    public static byte[] Prefix(KeyType keyType, ReadOnlySpan<byte> rawKey);

    /// Decode: strip the multicodec prefix and return (KeyType, rawKeyBytes).
    public static (KeyType KeyType, byte[] RawKey) Decode(ReadOnlySpan<byte> prefixedKey);
}

public static class MultibaseEncoder
{
    /// Encode bytes as a multibase string (default: base58btc, prefix 'z').
    public static string Encode(ReadOnlySpan<byte> data, MultibaseEncoding encoding = MultibaseEncoding.Base58Btc);

    /// Decode a multibase string back to raw bytes.
    public static byte[] Decode(string multibaseString);
}

public enum MultibaseEncoding
{
    Base58Btc,  // prefix 'z'
    Base64Url,  // prefix 'u'
    Base32Lower // prefix 'b'
}

public static class JwkConverter
{
    /// Convert a KeyPair to a public-only JWK.
    public static JsonWebKey ToPublicJwk(KeyPair keyPair);

    /// Convert a KeyPair to a JWK that includes private key material.
    public static JsonWebKey ToPrivateJwk(KeyPair keyPair);

    /// Extract the key type and raw public key bytes from a JWK.
    /// Inverse of ToPublicJwk — determines KeyType from the JWK's "crv" parameter
    /// and decodes the raw public key bytes from the coordinate parameters.
    public static (KeyType KeyType, byte[] PublicKey) ExtractPublicKey(JsonWebKey jwk);
}
````

---

## 5. DID Method: did:key

### 5.1 Specification

W3C CCG did:key Method — https://w3c-ccg.github.io/did-method-key/

### 5.2 DID Format

```
did:key:<multibase-encoded-multicodec-prefixed-public-key>
```

Example: `did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK`

### 5.3 Create

1. If `ExistingKey` is provided, validate that `ExistingKey.KeyType == KeyType` and use
   `ExistingKey.PublicKey` as the raw public key bytes. Otherwise, generate a new key pair
   of the requested `KeyType`.
2. Multicodec-prefix the public key bytes.
3. Multibase-encode with base58btc (`z` prefix).
4. The DID is `did:key:` + the multibase string.
5. Derive the DID Document algorithmically (see Resolution).

### 5.4 Resolve

Resolution is entirely deterministic — no network, no state:

1. Parse the DID, extract the multibase-encoded portion. It must begin with `z` (base58-btc): did:key v0.9
   lists that header for every key type NetDid supports and requires `invalidDid` otherwise, "so that
   each public key has exactly one `did:key` value".
2. Multibase-decode, then multicodec-decode to get `(KeyType, rawPublicKey)`.
3. Build the DID Document:
   - `id`: the DID
   - `verificationMethod[0]`: the key, with `id` = `{did}#{multibase}`, type based on key type
   - `authentication`, `assertionMethod`, `capabilityDelegation`, `capabilityInvocation`: all reference `verificationMethod[0]`
   - If Ed25519: also derive X25519 key agreement key and add it to `keyAgreement`
4. Return the DID Document.

### 5.5 Key Type → Verification Method Type Mapping

| KeyType      | VM Type (Multikey) | VM Type (JWK)    | Curve        |
| ------------ | ------------------ | ---------------- | ------------ |
| Ed25519      | `Multikey`         | `JsonWebKey2020` | Ed25519      |
| X25519       | `Multikey`         | `JsonWebKey2020` | X25519       |
| P-256        | `Multikey`         | `JsonWebKey2020` | P-256        |
| P-384        | `Multikey`         | `JsonWebKey2020` | P-384        |
| secp256k1    | `Multikey`         | `JsonWebKey2020` | secp256k1    |
| BLS12-381 G1 | `Multikey`         | `JsonWebKey2020` | BLS12-381 G1 |
| BLS12-381 G2 | `Multikey`         | `JsonWebKey2020` | BLS12-381 G2 |

### 5.6 BBS+ Key Usage in did:key

When creating a `did:key` with a BLS12-381 G2 key, the resulting DID Document advertises the key for `assertionMethod` (credential issuance with selective disclosure) and `capabilityInvocation`. The key is NOT added to `authentication` because BBS+ signatures are not suitable for challenge-response authentication (they are designed for credential signing and proof derivation).

Example DID: `did:key:zUC7DerdEmfZ8GgSqnmUZjJiKJGYmVzRR7YXVP5eq3jtyLMtnDq...`

The multicodec prefix `0xeb` identifies the key as a BLS12-381 G2 public key (96 bytes).

### 5.7 Configuration

```csharp
public sealed record DidKeyCreateOptions : DidCreateOptions
{
    public required KeyType KeyType { get; init; }

    /// Optional: wrap an existing key instead of generating a new one.
    /// When provided, the did:key is derived from ExistingKey.PublicKey.
    /// ExistingKey.KeyType must match KeyType (validated at creation time).
    /// Accepts any ISigner — works with both in-memory KeyPairSigner and
    /// HSM-backed signers where the private key never leaves the enclave.
    public ISigner? ExistingKey { get; init; }

    public bool EnableEncryptionKeyDerivation { get; init; } = true; // Derive X25519 from Ed25519
    public VerificationMethodRepresentation Representation { get; init; } = VerificationMethodRepresentation.Multikey;
}

public enum VerificationMethodRepresentation
{
    Multikey,       // "publicKeyMultibase" property
    JsonWebKey2020  // "publicKeyJwk" property
}
```

---

## 6. DID Method: did:peer

### 6.1 Specification

DIF Peer DID Method Specification — https://identity.foundation/peer-did-method-spec/

### 6.2 Supported Numalgo Variants

**Numalgo 0** — Inception key only. Functionally identical to did:key. Format: `did:peer:0<multibase-multicodec-public-key>`.

**Numalgo 2** — Inline keys and services. Each key is purpose-prefixed per the DIF peer-DID spec:

- `A` = assertion (assertionMethod)
- `E` = encryption / key agreement (keyAgreement)
- `V` = verification / authentication (authentication)
- `I` = capability invocation (capabilityInvocation)
- `D` = capability delegation (capabilityDelegation)
- `S` = service block (JSON encoded, then base64url-encoded)

Format: `did:peer:2.<purpose><multibase-key>.<purpose><multibase-key>.<purpose><encoded-service>`

**Numalgo 4** — Short-form + long-form. The "input document" (a DID Document without `id`) is serialized, hashed (SHA-256), and multibase-encoded to form the short-form DID. The long-form appends the full encoded input document for initial exchange. After first exchange, only the short-form is used.

Format:

- Short: `did:peer:4<short-form-hash>`
- Long: `did:peer:4<short-form-hash>:<long-form-encoded-document>`

### 6.3 Create

```csharp
public sealed record DidPeerCreateOptions : DidCreateOptions
{
    public required PeerNumalgo Numalgo { get; init; }

    // Numalgo 0: single key
    public KeyType? InceptionKeyType { get; init; }

    // Numalgo 2: explicit keys and services
    public IReadOnlyList<PeerKeyPurpose>? Keys { get; init; }
    public IReadOnlyList<Service>? Services { get; init; }

    // Numalgo 4: full input document
    public DidDocument? InputDocument { get; init; }
}

/// did:peer only needs the public key (it's encoded into the DID string, no signing occurs).
/// Accepts ISigner for consistency with other methods and HSM compatibility
/// (the public key is extracted via signer.PublicKey; SignAsync is not called).
public sealed record PeerKeyPurpose(ISigner Key, PeerPurpose Purpose);

public enum PeerPurpose { Assertion, KeyAgreement, Authentication, CapabilityInvocation, CapabilityDelegation }
public enum PeerNumalgo { Zero = 0, Two = 2, Four = 4 }
```

### 6.4 Resolve

Keys in numalgo 0 and 2 must be base58-btc (multibase prefix `z`, the ABNF's `transform = "z"`), and so
must the numalgo 4 long form; another base resolves `invalidDid`, so one key or document has one DID.
A numalgo 2 identifier must follow the ABNF (`"did:peer:2" 1*element`, `element = "." …`): the separator after `2` is `.` and no element is empty; element order is not checked, since the ABNF allows any order. A numalgo 2 service block must be canonical base64url without padding (no non-zero unused bits). The service JSON itself is not canonical: the spec allows abbreviated and full names, member order and whitespace.

Numalgo 0: Same algorithm as did:key — decode the key, build the document.

Numalgo 2: Parse the DID string, extract each purpose-prefixed segment, decode keys and service blocks, assemble the DID Document with appropriate verification relationships.

Numalgo 4 long-form: Decode the appended input document, verify the short-form hash matches the SHA-256 of the encoded document, populate the DID Document (inserting the DID as `id` and prefixing all relative references). If the template names a placeholder DID as its `id` (the spec forbids this, but NetDid contextualizes it), that DID is replaced by the did:peer:4 DID in controllers, references, and verification-method and service ids alike, and only at a DID boundary (`#`, `/`, `?`, `;` or the end), so `did:example:abcd` is never treated as under `did:example:abc` (issue #145).

Numalgo 4 short-form: The resolver MUST already possess the long-form (received during initial exchange). If the long-form is not available, resolution fails with `notFound`.

### 6.5 Service Encoding (Numalgo 2)

Services in numalgo 2 are encoded per the spec's abbreviation rules:

| Full Property      | Abbreviated |
| ------------------ | ----------- |
| `type`             | `t`         |
| `serviceEndpoint`  | `s`         |
| `routingKeys`      | `r`         |
| `accept`           | `a`         |
| `DIDCommMessaging` | `dm`        |

As the DIF spec says ("Recursively replace common strings in key names and type value"), the first four rows apply to **member names at every depth**, including inside `serviceEndpoint` (`{"t":"dm","s":{"uri":…,"a":[…],"r":[…]}}`), and `DIDCommMessaging` → `dm` applies **only to the type value**. Resolution expands exactly the same way. Create refuses a name that is itself an abbreviation (`t`, `s`, `r`, `a`) and the type `dm`, which would resolve as something other than the caller wrote. The spec's example DID is reproduced byte for byte and resolved with `accept`/`routingKeys` (issue #145).

Service ids: "service id attributes MUST be relative". An explicit relative id is encoded and kept as written; only a service without an id gets `#service`, `#service-1`, …. An absolute id throws `ArgumentException` on Create and makes Resolve return `invalidDid`. A key's `MultibasePublicKey` must not contain `.` (the segment separator). Create returns the document its DID resolves to.

The service JSON is serialized, base64url-encoded (no padding), and appended with an `S` purpose prefix.

---

## 7. DID Method: did:webvh

### 7.1 Specification

DIF did:webvh v1.0 — https://identity.foundation/didwebvh/

### 7.2 DID Format

```
did:webvh:<SCID>:<domain>:<optional-path-segments>
```

Example: `did:webvh:QmRwq46VkGuCEx4dyYxxexmig7Fwbqbm9AB73iKUAHjMZH:example.com`

The SCID (Self-Certifying Identifier) is the SHA-256 multihash of the JCS-canonicalized
preliminary genesis log entry (computed with `{SCID}` placeholders — see §7.5), encoded as
**bare base58btc**. The 34-byte multihash wire value is `0x12 0x20 <32-byte digest>`; the text
has no multibase `z` prefix. This makes the DID self-certifying: the SCID cryptographically binds
to the genesis state, and any tampering with the genesis entry invalidates the SCID.

### 7.3 Legacy Fallback to did:web

A `did:webvh` can be mapped to a `did:web` URL by removing `vh` from the method name and dropping the SCID segment:

```
did:webvh:QmRwq46V...:example.com  →  did:web:example.com
```

This provides a **legacy fallback** for resolvers that only understand did:web — they can
consume the `did.json` file at the web endpoint. However, this is NOT an equivalent
representation: the did:web fallback loses the SCID binding (the document is no longer
self-certifying), the cryptographic history chain (`did.jsonl` verification), and the
pre-rotation and witness security guarantees that make did:webvh distinct. The
`alsoKnownAs` property in the DID Document links back to the did:webvh identifier,
allowing consumers to upgrade to full did:webvh verification when possible.

### 7.4 DID Log Structure

The DID history is stored as a JSON Lines file (`did.jsonl`), where each line is a log entry.
The genesis entry shown below is the **final form** (after SCID placeholder replacement and signing — see §7.5):

```json
{
  "versionId": "1-QmEntryHash...",
  "versionTime": "2026-03-01T00:00:00Z",
  "parameters": {
    "method": "did:webvh:1.0",
    "scid": "QmRwq46V...",
    "updateKeys": ["z6Mkf..."],
    "deactivated": false
  },
  "state": {
    /* full DID Document — id is "did:webvh:QmRwq46V...:example.com" */
  },
  "proof": [
    {
      "type": "DataIntegrityProof",
      "cryptosuite": "eddsa-jcs-2022",
      "verificationMethod": "did:key:z6Mkf...#z6Mkf...",
      "proofPurpose": "assertionMethod",
      "proofValue": "z5d..."
    }
  ]
}
```

Each entry's `versionId` has the format `<version-number>-<entry-hash>`, where the entry hash
chains to the predecessor `versionId`. The SCID and genesis entry hash are distinct: the SCID is
computed from the placeholder-bearing preliminary genesis, while the genesis entry hash is computed
after SCID substitution with `versionId` temporarily set to the SCID.

**Controller proofs (issue #101).** A did:webvh entry requires at least one controller proof. One
active update key is sufficient to authorize the entry. Every supplied controller proof is processed
by DataProofsDotnet's `DataIntegrityProofPipeline` and authorized by NetDid's did:webvh policy: it
must use `DataIntegrityProof`, `eddsa-jcs-2022`, and `assertionMethod`; its `verificationMethod` must
be an anti-spoofed `did:key` whose Ed25519 multibase appears verbatim in the active `updateKeys`; and
its signature must verify. If any supplied proof fails any check the entry is rejected, per the
spec's Authorized Keys rule ("Resolvers MUST reject an entry whose proof fails any check").
Controller proofs do not use threshold semantics (that exception is witness-specific). The official
log-entry schema permits `proof` as a single proof object or an array; NetDid parses both and treats
`created` as optional per that schema.

The did:webvh v1.0 schema requires the controller-proof members *at minimum* and leaves additional
properties open. NetDid preserves the exact JSON for each parsed proof object and includes unknown
members in signature verification, but it claims semantic enforcement only where a policy exists.
A present proof `id` must pass a conservative `System.Uri`-compatible absolute-URI check without
surrounding whitespace. This accepts the DID, URN, and HTTPS forms covered by NetDid, but is not full
WHATWG valid-URL-string conformance and can reject other standards-valid forms. Present proof ids
must also be unique under ordinal equality so `previousProof` resolution cannot depend on proof-array
order. The pipeline resolves `previousProof` references and rejects dangling references; a proof
whose `expires` is at or before the entry's `versionTime` is expired (verification time is pinned to
`versionTime`). Other extension members are signature-bound, not generically application-validated.
A JSON `null` in a member the Data Integrity pipeline models (`id`, `cryptosuite`, `created`, `expires`,
`verificationMethod`, `proofPurpose`, `challenge`, `domain`, `nonce`, `previousProof`, `@context`,
`proofValue`) makes the entry invalid (`invalidDidLog`; `FormatException` for Update and Deactivate).
DataProofsDotnet drops such a `null` before hashing (moisesja/dataproofs-dotnet#100), so it could be added
without the key, while a conforming verifier rejects it.
A single-object `proof` container is
normalized to a one-element array when Update/Deactivate reserialize the log; the proof object's
JSON itself remains verbatim, so normalization does not change its signature input. The pinned
DataProofsDotnet model supports scalar `domain` only; a standards-valid array-valued `domain` is a
documented upstream compatibility limitation and is rejected by this version of NetDid.
To keep universal validation sound the parser rejects duplicate JSON members anywhere in a fetched
entry (`AllowDuplicateProperties = false`) — `System.Text.Json` keeps the last of a duplicate pair,
so a decoy `proof` beside a valid one would otherwise be silently dropped — and maps JSON-access
failures at the parse boundary to `invalidDidLog`, never `notFound`. One such failure is an
unpaired UTF-16 surrogate escape. In a member name it fails during the parse itself, because
duplicate rejection has to decode each name to compare it. In a value it fails when the string is
decoded, so the parser decodes every string in the entry once. Otherwise a value the typed model
never reads, such as an unknown `publicKeyJwk` member, would first be decoded during hashing,
outside the boundary (issue #145). did.jsonl and witness files are decoded as strict UTF-8;
malformed byte sequences are never silently replaced before hash or proof verification.

Complete proofs produced outside NetDid MUST enter the public authoring surface through
`DataIntegrityProofValue.Parse(string)` or `DataIntegrityProofValue.FromJson(JsonElement)`. Both
factories reject duplicate JSON members recursively, retain the complete proof object for signing
and publication fidelity, and derive the modeled type, cryptosuite, verification method, created
time, purpose, and proof value from that same object. `RawJson` remains internally settable only, so
a caller cannot construct a raw/modeled dual state with different authorization fields.

Fetched-entry integrity input MUST retain every semantic JSON member, including nested members under
`parameters` and `state` that the public typed model does not surface. `LogEntrySerializer` keeps
private, reference-identity wire provenance plus a fingerprint of the modeled entry at parse time.
For an unchanged parsed entry, entry-hash/SCID input replaces only top-level `versionId`, proofless
hash/witness input removes only top-level `proof`, and controller verification consumes the complete
secured entry. Update/Deactivate re-emission retains those fetched nested members. A public `with`
clone has no provenance, and an in-place modeled mutation changes the fingerprint, so either case
falls back to modeled serialization instead of allowing stale wire data to override caller intent.

Verifying each proof re-canonicalizes the entry, and `created` is attacker-chosen and part of the
signed configuration, so one active key can mint arbitrarily many *distinct* valid proofs. The
resolver therefore imposes an explicit, configurable resource limit on controller proofs per entry
(default 8); an entry beyond the limit is rejected as `invalidDidLog`. Direct construction configures
it with `new DidWebVhMethod(client, logger: null, maxControllerProofsPerEntry: value)` and dependency
injection with `builder.AddDidWebVh(httpClientOptions: null, maxControllerProofsPerEntry: value)`.
The existing constructor and registration signatures are retained to avoid source and binary
breaks. Values must be positive. This is a resource policy, not a conformance rule; raising it
deliberately increases attacker-controlled canonicalization and signature work.

`versionTime` is part of the hash- and proof-protected entry. NetDid formats it in UTC with
the invariant Gregorian calendar, preserving fractional seconds when present while retaining
the existing whole-second form when the fraction is zero. Parsing requires an explicit UTC `Z`
or `+00:00` zone and version-time selection uses the same invariant interpretation. The exact
parsed timestamp string is retained for hash/proof verification, so an intermediary cannot rewrite
it to a normalized equivalent that was never signed. A resolver MUST NOT discard authenticated
fractional precision before recomputing an entry hash or selecting a version, and an invalid
`versionTime` resolution option MUST NOT silently fall back to the latest version. A fetched log
entry whose `versionTime` is non-UTC or otherwise invalid MUST be reported as `invalidDidLog`, not
as `notFound`. Adjacent entries MUST also be strictly increasing by parsed instant: every entry
after genesis must have a `versionTime` later than its predecessor. Equal or decreasing values
invalidate the chain even when their hashes and proofs are otherwise authentic. The comparison
does not normalize, replace, or reserialize the authenticated wire token.

Every validated entry's `versionTime`, genesis included, MUST also be no more than 5 minutes
ahead of the resolver's current time (issue #131; did:webvh v1.0 Read step 4: "Entries that
exceed this tolerance MUST cause resolution to fail", with a SHOULD of "no more than 5 minutes").
The bound is inclusive (exactly 5 minutes ahead is accepted) and fixed: raising it would exceed
the spec's SHOULD, and lowering it would only reject logs that other conforming resolvers
accept. `LogChainValidator` enforces it at the same per-entry choke point as the `state.id` SCID
rule, before hash and proof work, comparing `versionTime - now` so that no pair of instants can
overflow. The resolver's current time comes from `DidWebVhMethod.Clock` and is observed **once
per operation**: one resolution passes the same observation to its requested-prefix pass and its
deactivation-tail pass, so the two cannot disagree at the boundary. The rule makes validity
clock-dependent: a log rejected now becomes acceptable once the resolver's clock is within 5
minutes of its entries. `CachingDidResolver` caches only results that carry a document, so a
rejected log is not cached, as the spec's "SHOULD NOT cache a DID that fails verification" asks.
A cached success reflects the clock at the moment it was resolved: a historical resolution whose
deactivation tail was still beyond the tolerance is cached without `deactivated` until its TTL
expires — the same staleness as a deactivation published after the cache entry was filled.
NetDid's writer never authors past its *own* clock, so the rule also requires synchronized writer
clocks: a writer whose clock runs fast publishes entries that resolvers with correct clocks reject
(and that Update/Deactivate on a correct clock refuse) until real time reaches them. Because every
later entry must be strictly later, appending cannot repair this; the controller waits, or
republishes the log without the rejected entries.

NetDid *authors* whole-second `versionTime`s (issue #127) and never authors a `versionTime`
later than the authoring clock. This conservative writer policy guarantees the did:webvh update
rule that the entry timestamp be "the time the DID will be retrieved by a witness or resolver,
or before"; resolver-side future-skew tolerance is leniency for reading, not permission to write
future time. Create truncates the current UTC instant to a whole second. Update and Deactivate use
the current whole second when it is strictly later than the supplied log's latest entry; otherwise
they *wait* for the next whole second after that entry to actually arrive before stamping it,
throttling a same-second burst to ~1 write per second. A single monotonic deadline bounds the
aggregate wait at 2 seconds across every retry, including when UTC stalls or moves backward.
Because DID Core §7.3 mandates whole-second `created`/`updated` in resolution metadata, whole-second
authoring makes `created`/`updated`/`versionTime` coincide exactly for NetDid-authored logs —
the serialized `updated` value identifies the version it came from. When the supplied log's
next strictly increasing whole-second timestamp cannot be reached within the 2-second aggregate
budget (because of a future-dated head, stalled/backward UTC clock, or severe clock skew), Update
**and** Deactivate fail closed with `ArgumentException` and an explicit
retry-after-the-clock-advances contract:
under strict monotonicity and the no-future-authoring rule, appending — including an immediate
deactivation — past such a head is impossible, and an honest failure is the only truthful
result (a "successful" future-dated entry would be rejected by resolvers that enforce the
spec's read-side skew rule, NetDid included). Update and Deactivate validate the supplied log
with the same read-side rule first, so the two failures split by how far the head is ahead of
the clock: more than 5 minutes ahead, the log itself is invalid and the operation throws
`LogChainValidationException`; at most 5 minutes ahead but with its next whole second beyond the
2-second authoring wait, the log is valid but not yet appendable and the operation throws
`ArgumentException`. A log whose head
is at the maximum representable timestamp is therefore rejected as invalid (the
`ArgumentException` "cannot be advanced" path remains only for a clock within 5 minutes of it).

For *imported* logs authored with fractional `versionTime`s, reading is unchanged: fractional
precision is preserved, selected, and re-serialized exactly. For such logs the whole-second
`created`/`updated` projection is inherently lossy and MUST NOT be used as a version selector —
`versionTime`/`versionId` are the only selectors. Consumers must never feed a serialized
`updated` value back as a `versionTime` resolution query for logs that may carry sub-second
versions.

### 7.5 Create

The genesis entry uses a two-pass algorithm to resolve the inherent circularity: the SCID
is derived from the entry, but the entry contains the SCID. The did:webvh spec defines a
well-known placeholder string (`{SCID}`) that stands in for the real SCID during the first pass.

1. Generate an Ed25519 key pair (the "update key"). Validate the deployment domain and path
   with the same location rules used for resolution (§7.6). Canonicalize the encoded port separator
   to `%3A` before constructing the template. Validate the final published DID before signing.
2. Build the initial DID Document with desired verification methods and services. Use the
   literal placeholder `{SCID}` everywhere the SCID would appear (the DID `id` field,
   verification method `id` and `controller` values, etc.).
3. Construct the preliminary genesis log entry with parameters: `scid` set to `{SCID}`, `updateKeys`,
   optional pre-rotation commitment, optional witnesses. The preliminary `versionId` is the literal
   `{SCID}` placeholder with no version-number prefix.
4. JCS-canonicalize the preliminary genesis entry and SHA-256 hash it. Wrap the 32-byte digest as
   the complete multihash `0x12 0x20 <digest>` and encode it as bare base58btc (no multibase `z`
   prefix) to produce the SCID value.
5. Replace every occurrence of the `{SCID}` placeholder in the log entry with the computed
   SCID value — in `parameters.scid`, `versionId`, the DID Document `id`, verification
   method IDs, controllers, and any other fields that reference the DID.
6. With the substituted SCID still serving as the preliminary `versionId`, JCS-canonicalize and
   hash the entry again using the same complete-multihash and bare-base58btc encoding. This produces
   a distinct genesis `entryHash`.
7. Replace the preliminary `versionId` with `1-<entryHash>` and sign the finalized genesis log entry
   with the update key using Data Integrity Proof
   (eddsa-jcs-2022). The proof is over the entry with the real SCID, not the placeholder.
8. Return: the DID string, the DID Document, the `did.jsonl` content (single line), and a
   `did.json` file for did:web compatibility. The parallel `did.json` projection adds the
   implicit `#files` and `#whois` services when the controller has not explicitly defined them;
   the signed `did.jsonl` state remains controller-authored and does not gain derived services.
9. The caller is responsible for publishing `did.jsonl` and `did.json` at the correct web URL.

### 7.6 Resolve

For historical did:webvh resolution, `DidResolutionOptions.VersionNumber` selects the
one-based log entry whose signed `versionId` has the matching numeric prefix. Chain
validation authenticates that identity through the selected entry.
[did:webvh v1.0 resolution](https://identity.foundation/didwebvh/v1.0/#read-resolve)

The ordinal accepts positive ASCII decimal integers through 2,147,483,647. Leading zeros
are permitted in the query. A valid ordinal beyond the log returns `notFound`. NetDid returns
`invalidOptions` for combined direct did:webvh selectors and for malformed or unsupported
ordinals. A single empty legacy selector follows the method's existing validation. The
DID URL query rules in §10.4 apply before resolution.

The cache distinguishes an omitted option from an empty string and encodes arbitrary
string values without collisions at field boundaries. The resolved representation, ordinal,
other version selectors, and log inclusion are part of the cache key.

1. Validate the bare DID using the [did:webvh v1.0 identifier rules](https://identity.foundation/didwebvh/v1.0/#method-specific-identifier) and transform it to HTTPS (issue #139). The SCID must be a 46-character bare base58btc SHA-256 multihash with a 32-byte digest. Validate the raw DNS name and optional `%3A` or `%3a` port separator followed by 1–5 ASCII digits. After one percent-decoding pass, normalize the DNS host through .NET `IdnMapping` with STD3 naming rules, enforce DNS label and name length limits, and reject IP literals, localhost, and non-DNS URL authorities. The runtime’s IDNA compatibility mappings can differ from strict IDNA2008 character handling. Require the decimal port to be 1–65535. Validate and percent-decode each deployment path segment once, reject empty segments, dots, separators, and leading or trailing whitespace, then percent-encode the validated segment for the URL. NetDid also rejects decoded controls, ASCII spaces, and reserved delimiters such as `?`, `#`, and `%` in paths. The same mapper validates log, witness, and implicit resource URLs. Update applies this validation before signing when producing the parallel did:web document. Leave the requested DID text intact for log verification. If initial mapping rejects the identifier, return `invalidDid` before any fetch. Log the original encoded DID capped at 256 characters and a library-owned reason. Richer resolution error metadata is tracked in #123.
2. Resolve the host and fetch `did.jsonl` via HTTP. The default transport vets every resolved address and pins the connection to a vetted public address so DNS rebinding cannot create a second, unchecked resolution. It rejects the entire answer set if any address is non-public, does not use a forward proxy, and does not follow redirects. A custom `IWebVhHttpClient` is responsible for enforcing an equivalent egress policy. Return `notFound` when the log is missing.
3. Parse each JSON Lines entry sequentially.
4. Validate the genesis entry by independently reconstructing both hashes: restore the SCID as the
   preliminary `versionId` and verify the published genesis entry hash, then restore `{SCID}` in all
   SCID-bearing values and verify the SCID. The SCID and genesis entry hash MUST NOT be conflated.
5. For every validated entry, genesis included, require `versionTime` to be no more than 5 minutes ahead of the resolver's current time, observed once per resolution (issue #131; see the timestamp rules above). For each subsequent entry: require `versionTime` to be strictly later than the previous entry, validate **every** supplied controller proof (required type/cryptosuite/purpose, valid signature, signer verbatim in the active `updateKeys` — one authorized signer authorizes the entry, but any invalid or unauthorized extra proof invalidates it; see §7.4), verify the hash chain links to the previous entry, and verify parameter constraints (pre-rotation key commitments and witness policy shape). The same universal proof rule applies to the genesis entry against its own declared `updateKeys`.
6. **Bind the DID's self-certifying SCID to the genesis (issue #82).** The SCID segment of the requested DID string MUST equal the genesis entry's SCID (`entries[0].Parameters.Scid`, already proven equal to the recomputed genesis hash by step 4). The target entry's `state.id` (an author-controlled field) matching `did` is necessary but **not** sufficient: without the SCID check, a host/CDN/MITM adversary can serve a self-consistent genesis signed by their own key with `state.id` set to the victim's DID and impersonate it, collapsing did:webvh's security to plain did:web. Reject with `invalidDidLog` on mismatch.
   - **Per-entry SCID identity (issue #101).** did:webvh v1.0 additionally requires the SCID segment of `state.id` to be byte-for-byte identical to `parameters.scid` **for every entry, not just the first**, "independently of whether portability is enabled" — only the host/path portion may change under portability. `LogChainValidator` enforces this for the genesis and every subsequent validated entry (an entry whose `state.id` carries a foreign SCID, is not a `did:webvh` DID, or omits `state.id` fails chain validation → `invalidDidLog`). Historical resolution requires the selected prefix to pass controller validation independently (step 9). Later controller-validated entries can supply cumulative witness proof for the selected version and contribute current metadata. Latest resolution requires validation of the full chain.
7. Validate every explicitly declared witness policy before it can take effect, at genesis and on every later transition. The disabling form is the empty object `{}`. A configured policy MUST contain both `threshold` and a non-empty `witnesses` list; `threshold` MUST be in the inclusive range `1..count(distinct witness ids)`; every id MUST already be Unicode NFC-normalized, MUST be unique under ordinal comparison in that canonical form, MUST be a bare `did:key` DID, and MUST encode an Ed25519 key compatible with `eddsa-jcs-2022`. Missing fields, duplicate or non-canonical ids, zero/negative/out-of-range thresholds, malformed keys, and unsupported key types invalidate the log rather than being coerced to “no witnesses.”
8. Determine the witness authority for every entry. Genesis is governed by the witness policy it declares. The first later entry that changes from no active witnesses to a configured policy is immediately governed by that new policy and MUST itself be witnessed. Once a policy is active, it governs the entry that lowers, removes, or replaces it, and the replacement takes effect only after that entry is published. If any entry through the requested version requires witnessing, fetch `did-witness.json` and validate cumulative witness coverage against those authorizing policies. `did-witness.json` is a JSON array of `{ "versionId": ..., "proof": [...] }` entries (the member is `proof`, singular, per did:webvh v1.0 — issue #135), parsed strictly: UTF-8, duplicate JSON members rejected, and a parse failure is logged with its reason before resolution reports `witnessValidationFailed`.

   Each witness proof is an `eddsa-jcs-2022` Data Integrity proof with `proofPurpose: assertionMethod` and a verificationMethod in the strict `did:key:<multibase>#<multibase>` form (the bare-DID form is not counted — conforming resolvers discard it), whose input document is `{"versionId": "<versionId>"}` — not the log entry itself. The `versionId` embeds the entry hash that chain validation independently recomputes before witness validation runs, so an approval still binds the full entry content, and the input document is always built from the chain-validated entry's `versionId`, never from the witness file's claimed key. Proofs are verified with their complete wire configuration through the Data Integrity pipeline: signature-bound members such as `expires` and extensions are honored, and an unsigned injected member fails verification. The exception is a JSON `null` in a modeled member, which the pipeline drops before hashing (moisesja/dataproofs-dotnet#100); NetDid refuses such a proof before verification: it makes `did-witness.json` fail to parse, as other malformed witness proofs do, so a version that needs witnessing resolves `witnessValidationFailed`, and a historical resolution's later metadata stops before the first witnessed entry. A candidate with `previousProof` is verified with the complete dependency closure found in the same version bucket. Missing, duplicate/ambiguous, repeated, or cyclic references fail closed. A failed aggregate MUST NOT memoize an individually successful dependency as valid; positive dependency verdicts are reusable only after the entire supplied closure verifies. Dependency proofs provide Data Integrity context only: the configured candidate's signer is the sole possible approval, while an unconfigured dependency may be cryptographically verified but is never counted toward the threshold. A syntactically valid proof that cannot be represented by JCS is an invalid proof, not a resolver exception. On the authoring side (Create/Update/Deactivate), such a proof supplied through `WitnessProofs` or `CurrentWitnessContent` is rejected with `ArgumentException` naming that parameter: no eddsa-jcs-2022 verifier can check it, so publishing it would be a dishonest success. The same applies to a null entry, proof list, proof, or `versionId`, and to an unpaired UTF-16 surrogate in a `versionId` or a modeled proof member (issue #145).

   A version's proofs may be split across duplicate-`versionId` entries (the ts reference implementation authors one entry per proof) and are aggregated. Semantically identical proofs are deduplicated by the JCS-canonical complete proof object, so whitespace, property order, or parsed-versus-programmatic provenance cannot multiply an approval or grow a republished artifact; signature-bound extensions remain part of identity. Proof-less entries and proofs without the optional `created` member are tolerated and simply contribute no approvals or verify without `created`, respectively. Count a configured witness only after its proof verifies and binds to the exact configured `did:key` signer (never a `verificationMethod` prefix), and count each distinct signer at most once per required entry.

   Witness validation is indexed and near-linear in the chain plus relevant proof candidates: it validates each distinct inherited policy object once, indexes configured signer membership once per validation pass, advances each signer's descending-version coverage cursor monotonically instead of rescanning every suffix, and orders only the selected dependency closure rather than rescanning the full same-version bucket. Cancellation is observed before and after bounded JSON/JCS operations and throughout library-owned indexing, policy, proof, and dependency-array loops. One resolution-local verification ledger — not a process singleton or a fresh budget per validation pass — is reused for both the requested historical prefix and the optional current-metadata tail check. Its configurable cryptographic-work budget (default 1024) charges the actual proof-closure size sent through the pipeline and fails closed when exhausted. Direct callers set both budgets with `new DidWebVhMethod(client, logger: null, maxControllerProofsPerEntry: controllerValue, maxWitnessProofVerifications: witnessValue)`; DI callers use the additive, binary-compatible `builder.AddDidWebVh(httpClientOptions: null, maxControllerProofsPerEntry: controllerValue, maxWitnessProofVerifications: witnessValue)` overload. Existing constructor and registration signatures retain the default witness budget.
9. Return a projected DID Document from the selected valid entry. The projection preserves every
   controller-defined service and adds either missing did:webvh implicit service: `#files` with
   type `relativeRef` and the HTTPS resource-directory endpoint, and `#whois` with type
   `LinkedVerifiablePresentation`, the Linked-VP context, and `<resource-directory>/whois.vp`.
   Relative (`#files` / `#whois`) and absolute (`<did>#files` / `<did>#whois`) controller entries
   both override the corresponding default independently. In the parallel `did.json`, an entry in
   the did:web form (`did:web:<host>#whois`) is the override as well, so that document never
   carries two services with one id; Create and Update build `did.json` before signing, so an
   invalid projection fails before any signature is produced (issue #145). Projection occurs only after chain,
   identity, and witness validation and never mutates the parsed signed state. The v1.0 spec is
   explicit that path dereferencing must fall back to these services and that parallel `did:web`
   output must add them; serializing them in ordinary did:webvh resolution output is the
   interoperability behavior shared by all six pinned DIF vector implementations (issue #136),
   rather than an overstated independent materialization MUST.
   The shared `DidDocumentMetadata` record uses typed, optional properties for the supported
   did:webvh metadata. `Scid` exposes the verified genesis `scid` specified by
   [did:webvh v1.0 Read (Resolve)](https://identity.foundation/didwebvh/v1.0/#read-resolve).
   `VersionNumber` exposes the selected entry's one-based ordinal as numeric `versionNumber`, a
   non-normative interoperability extension emitted by five of the six pinned DIF reference
   implementations (issue #137). [The current DID Resolution draft](https://www.w3.org/TR/did-resolution/#metadata-structure)
   permits numbers, and [DID Core 1.0 §7.3](https://www.w3.org/TR/did-1.0/#metadata-structure)
   excludes them. Creation returns the same SCID and ordinal `1` for its genesis entry. Resolution
   uses the selected validated entry, including for historical or deactivated DIDs, without
   requiring the caller to request the log. Full-document dereferencing carries both fields into
   content metadata. Unset method-specific properties are omitted from JSON and the metadata
   dictionary. Existing common properties retain their existing null serialization behavior.
   did:webvh resolution and full-document dereferencing expose effective `watchers` and `witness`
   from the last valid log entry (issue #158). `ttl`, `portable`, and the version metadata
   describe the selected verified entry. A new watcher array replaces the previous array,
   including an explicit empty array. Absent settings report `[]` watchers, `"3600"` for TTL,
   `{}` for witnessing, and `false` for portability. TTL and the active witness threshold are
   invariant decimal strings in metadata. The active witness object contains `threshold` and
   `witnesses` entries with `id` values. `portable` reports the signed controller policy.
   Relocation remains unsupported. These four fields describe verified resolution state. Create
   reports the authored genesis identity and timestamps because witness publication may follow it.
   JSON serialization follows the caller's naming policy. The metadata dictionary uses camelCase.
   [did:webvh v1.0 Read (Resolve)](https://identity.foundation/didwebvh/v1.0/#read-resolve)

   For a historical query, the selected prefix must satisfy all controller and witness
   obligations through the requested entry. The resolver first validates controller entries
   through the same-DID published tail, stopping on the first invalid entry. It first uses
   witness evidence on or before the selected entry to preserve the proof budget for a version
   that can already be authenticated. If needed, verified later proofs on that controller-valid
   prefix can satisfy the selected entry's earlier obligations. Proofs on unpublished or
   controller-invalid entries contribute no evidence. One witness file, session and verification
   budget serve the selected version and the later metadata check.
   [did:webvh v1.0 witness verification](https://identity.foundation/didwebvh/v1.0/#verifying-witness-proofs-during-resolution)

   Current historical metadata comes from the latest prefix whose controller and witness
   obligations are verified. Every prefix check uses the same evidence range, up through the
   last controller-validated published entry on the same DID. If the complete tail is not
   witnessed, a binary search finds the latest verified prefix using the same proof verdicts
   and verification budget. An unavailable optional witness file limits metadata to the
   prefix before the first later witness-governed entry. Caller cancellation propagates.
   A verified later deactivation marks historical metadata and retains the selected document.
   Included log artifacts end at the selected entry. Signed log parameters keep their
   original representation.
   [did:webvh v1.0 Read (Resolve)](https://identity.foundation/didwebvh/v1.0/#read-resolve)

   Only genesis may set `portable: true`. Resolve, Update, and Deactivate validate this rule and
   require non-negative TTL. Update applies the same TTL check before signing. The log TTL
   accepts values up to 2,147,483,647 seconds. Omission inherits the prior TTL or uses 3,600
   at genesis. The parser rejects explicit legacy `null`. The value `"0"` conveys the
   controller's no-cache guidance. Historical TTL reports the signed cache guidance at the
   selected version. The current fields can change between historical reads, and NetDid's
   independent cache policy controls when it refreshes.
   [RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181#section-8)

   Resolution uses the genesis timestamp for `created` and the selected validated entry's
   timestamp for `updated` (issue #138). Create and resolution of genesis report the same
   value for both fields, following the
   [did:webvh v1.0 example](https://identity.foundation/didwebvh/v1.0/#read-resolve).
   [DID Core 1.0 §7.1.3](https://www.w3.org/TR/did-1.0/#did-document-metadata) and
   [DID Resolution §4.3](https://www.w3.org/TR/2026/CRD-did-resolution-1.0-20261130/#did-document-metadata)
   omit `updated` before an Update. For did:webvh, use `VersionNumber == 1` to identify the
   selected genesis version. For an unversioned latest resolution, version 1 also indicates
   that no later version was resolved. Full-document dereferencing carries `updated` into content
   metadata. `created` and `updated` serialize to whole seconds, and `versionTime` retains
   fractional precision.

   For historical resolution, the literal did:webvh v1.0 rule would return the last valid
   log entry's time even when a different entry was selected. NetDid keeps the selected-entry
   rule already used for historical versions after genesis. This follows the generic W3C
   rule's scope for versions that have been updated and the majority result in the
   [pinned DIF multi-update vector](https://github.com/decentralized-identity/didwebvh-test-suite/tree/f792ce4568c8c3efb3b6a055a1c2ba963dc00c35/vectors/multi-update).
   At version 1, TypeScript, Java, Java EECC, and Dart report the genesis time. Rust returns
   the time of version 3. Python returns the version 3 document despite the selector.
10. When `DidResolutionOptions.IncludeLog == true`, also surface the validated resolution scope as
   `Artifacts["did.jsonl"]` (UTF-8 JSONL) and `Artifacts["log.entries"]`
   (`IReadOnlyList<LogEntry>`). Latest resolution returns the complete fetched log after complete
   validation. A historical resolution selected by `versionId`, `versionTime`, or
   `versionNumber` returns only the exact raw and parsed prefix through the selected entry.
   Later entries MUST NOT be exposed in those artifacts.

#### Witness weight compatibility and migration

did:webvh 1.0 removed weighted approvals. `WitnessEntry.Weight` remains in the .NET model for
source compatibility, but it is semantically inert and new log entries do not serialize a
`weight` member. When NetDid parses a historical log that contains `weight`, it preserves and
re-emits that exact member while reconstructing immutable entries for hash/proof verification;
threshold evaluation still counts each distinct verified witness id as exactly one approval.
Legacy policies whose threshold exceeds their number of distinct witness ids are invalid under
did:webvh 1.0 and cannot be repaired in place because historical entries are immutable. Controllers
must establish a conforming replacement history/policy appropriate to their deployment before
upgrading; conforming legacy policies with `threshold <= count(distinct ids)` remain verifiable.

### 7.7 Update

1. Load the current DID log and validate the chain.
2. **Bind the inputs to the target DID (issue #82).** The supplied `CurrentLogContent` must belong to the `did` being updated — its latest entry's `state.id` MUST equal `did`, its **genesis SCID MUST equal the SCID in `did`** (the same self-certification binding resolution enforces, so an attacker-owned log cannot authorize an update of the victim DID merely by claiming its id), and the log MUST NOT already be deactivated. If `NewDocument` is supplied, `NewDocument.id` MUST equal `did`. This guarantees Update cannot emit a log that Resolve would reject **on DID/SCID identity grounds**. Witness validation remains a publication/resolution concern: a transition is governed by the prior-effective witness policy described in §7.6, including a transition that weakens or removes that policy. Violations throw `ArgumentException`.
   - *Exception note (issue #101):* the per-entry SCID identity rule is enforced during chain validation (step 1), which runs before this binding. A log that is internally SCID-inconsistent (e.g. a forged genesis whose `state.id` claims the victim DID while `parameters.scid` is the attacker's own hash) is therefore rejected earlier with `LogChainValidationException`, not the `ArgumentException` this step would otherwise raise. Both reject the log; the identity-binding `ArgumentException` covers the residual cases the chain rule does not (e.g. an internally consistent but unrelated log whose SCID simply differs from `did`).
   - *Portability note:* net-did does not implement did:webvh portability (there is no `Portable` field in `DidWebVhParameterUpdates`). If portability is added later, the `state.id == did` / `NewDocument.id == did` binding needs a carve-out for the domain-change entry.
3. Build a new log entry with the updated DID Document and/or parameters. When `NewDocument` is supplied it is **deep-copied exactly once** at the start of the update (one JSON-LD round-trip); hashing, signing, the published log, the `did.json` artifact, and `DidUpdateResult.DidDocument` all observe that single private snapshot, so a caller-supplied collection that returns different contents per enumeration cannot publish bytes that diverge from the hashed and signed bytes (the same trust-boundary treatment given to parameter collections). When `NewDocument` is `null`, the previous document is preserved **verbatim** from its retained wire JSON, so signed nested members the typed model does not surface survive into the new signed head rather than being silently dropped by a modeled rewrite (issue #101).
4. Determine whether pre-rotation governs the new entry from the previous effective `nextKeyHashes`. If it is non-empty, the new entry MUST explicitly contain non-empty `updateKeys` and an explicit `nextKeyHashes` array (which MAY be `[]` to end pre-rotation); every current `updateKeys` member MUST match a previous commitment, and the proof MUST be signed by one of those current keys. Otherwise, the proof signer MUST be in the previous effective `updateKeys`; an entry that first sets non-empty `nextKeyHashes` is therefore still authorized by the prior keys.
   Each commitment is `base58btc(multihash(SHA-256, UTF8(multikey)))`: bare base58btc over the
   complete `0x12 0x20 <32-byte digest>` multihash, without a multibase `z` prefix.
5. Chain the new entry to the previous one by setting the hash-input entry's `versionId` to exactly
   the previous entry's full published `versionId`, computing the entry hash, and only then publishing
   the new `versionId` as `<new-version-number>-<entryHash>`. The new version number is not part of the
   hash input.
6. Sign with an authorized update key.
7. Append to `did.jsonl`.
8. If witnesses are configured, collect witness signatures into `did-witness.json` (a JSON array of `{ "versionId": ..., "proof": [...] }` entries; each proof signs the `{"versionId": "..."}` input document — issue #135).
9. Return the new log entry for the caller to publish, with `DidUpdateResult.AuthorizationChange` set to `Changed`/`Unchanged` according to whether the update altered the authorization material (`updateKeys` / `nextKeyHashes` / `witness`) so a method-agnostic caller can enforce a document-only postcondition. (The type defaults to `Unknown` for methods that do not report evidence, so the postcondition fails closed.) Additionally, the driver reports key-specific evidence (issues #91 and #98): `UpdateKeyChange` is always `Changed`/`Unchanged` according to whether the **effective `updateKeys` set** itself changed (order-insensitive set comparison — a witness-only or commitment-only change reports `AuthorizationChange = Changed` but `UpdateKeyChange = Unchanged`), including while the resulting state retains pre-rotation. `RevealedUpdateKeys` carries a read-only copy of the complete key set eligible to authorize the entry just appended: the prior effective keys when prior commitments did not govern that entry (including an ordinary entry that activates pre-rotation for its successor), or the current entry's explicit, commitment-validated keys when prior commitments did govern it. Eligibility does not mean every listed key signed; the proof is valid when one member signed. `EffectiveUpdateKeys` is a different, forward-looking value: it carries the concrete keys authorized to sign the *next* log entry and remains `null` while the resulting state has non-empty `nextKeyHashes`, because those hashes do not reveal their future preimages. The properties must not be coalesced into a generic post-change key set because they answer different current-entry and next-entry questions. An entry that explicitly sets `nextKeyHashes: []` is still authorized under pre-rotation but returns the resulting state to ordinary authorization, so its effective `updateKeys` can again be reported as the next-entry signer set. A consumer enforcing an exclusive postcondition compares the applicable complete evidence set for equality rather than checking membership, which would accept unexpected extra keys. All caller-supplied parameter collections are snapshotted exactly once at the start of the update, so validation, hashing/signing, the serialized artifact, and the reported evidence always observe identical values even if the caller's collections mutate mid-operation.

### 7.8 Deactivate

1. Load and validate the current DID log, and **bind it to the target DID** (same latest-`state.id == did`, genesis-SCID, and not-already-deactivated checks as Update, issue #82).
2. Create a new log entry with `parameters.deactivated = true`. If the previous effective `nextKeyHashes` is non-empty, the deactivation entry is still governed by pre-rotation: it explicitly reveals the committed signing key in `updateKeys` and sets `nextKeyHashes: []`.
3. The DID Document in the final state is empty (or minimal).
4. Append to the log, sign, and publish.

### 7.9 Configuration

```csharp
public sealed record DidWebVhCreateOptions : DidCreateOptions
{
    public required string Domain { get; init; }           // e.g., "example.com"
    public string? Path { get; init; }                     // optional sub-path
    public required ISigner UpdateKey { get; init; }       // signs genesis log entry (HSM-safe)
    public IReadOnlyList<VerificationMethod>? AdditionalVerificationMethods { get; init; }
    public IReadOnlyList<Service>? Services { get; init; }
    public IReadOnlyList<string>? PreRotationCommitments { get; init; }  // hashes of next update keys
    public IReadOnlyList<string>? Watchers { get; init; }  // watcher service URLs
    public IReadOnlyList<string>? WitnessDids { get; init; }  // must be did:key DIDs
    public int WitnessThreshold { get; init; } = 0;
}

public sealed record DidWebVhUpdateOptions : DidUpdateOptions
{
    public required byte[] CurrentLogContent { get; init; }  // existing did.jsonl bytes
    public required ISigner SigningKey { get; init; }        // authorized update key (HSM-safe)
    public DidDocument? NewDocument { get; init; }
    public DidWebVhParameterUpdates? ParameterUpdates { get; init; }
}

/// VersionId, VersionTime, and VersionNumber are inherited from DidResolutionOptions.
/// Add webvh-specific resolution options here if needed in the future.
public sealed record DidWebVhResolveOptions : DidResolutionOptions;

public sealed record DidWebVhDeactivateOptions : DidDeactivateOptions
{
    public required byte[] CurrentLogContent { get; init; }  // existing did.jsonl bytes
    public required ISigner SigningKey { get; init; }        // authorized update key (HSM-safe)
}
```

### 7.10 HTTP Client Abstraction

```csharp
public interface IWebVhHttpClient
{
    Task<byte[]?> FetchDidLogAsync(Uri logUrl, CancellationToken ct);
    Task<byte[]?> FetchWitnessFileAsync(Uri witnessUrl, CancellationToken ct);
}
```

The default implementation uses a `SocketsHttpHandler` that disables redirects and proxies,
resolves the destination inside its connection callback, rejects non-public or mixed public/private
DNS answers, and connects directly to one of the vetted addresses. The same handler is installed by
`AddDidWebVh()`. Callers can inject their own client for testing or custom authentication. An
in-memory fake performs no network egress; a production custom transport that resolves untrusted
DIDs assumes responsibility for equivalent redirect and destination-address controls.
The mapper itself rejects localhost names and non-public IP literals in both Create and Resolve
before any client is called. This is an intentional breaking security boundary and has no opt-out:
local tests should use a public-looking host such as `example.com` with an in-memory fake that
performs no egress. A trusted fixture transport may instead route an explicit permitted hostname to
an allowlisted local endpoint. Supplying a custom client does not make `localhost` or private-IP
DIDs valid. Production custom transports that resolve untrusted DIDs remain responsible for
equivalent anti-SSRF and redirect controls; mandatory proxy deployments must define an equally
explicit trusted-proxy policy. The default handler also intentionally rejects NAT64 destinations,
so NAT64-dependent IPv6-only deployments need a custom client. Update and Deactivate perform no
network access and can process caller-supplied legacy logs, but artifacts that retain a now-rejected
private-host DID cannot be resolved by this version.

`DefaultWebVhHttpClient` hardens fetches against hostile or misconfigured did:webvh hosts via
`WebVhHttpClientOptions`:

- **Size**: `MaxDidLogBytes` (default 5 MiB) and `MaxWitnessFileBytes` (default 1 MiB) cap response
  bodies. Oversized declared `Content-Length` is rejected before the body is read; bodies without
  `Content-Length` are streamed and aborted once the cap is crossed.
- **Time**: `Timeout` (default 30 seconds) bounds the total wall-clock time of each fetch — response
  headers *and* body read — enforced with a per-fetch linked cancellation token, so it applies
  regardless of how the `HttpClient` was constructed and covers the body-read phase that
  `HttpClient.Timeout` does not cover under `ResponseHeadersRead` (issue #80). On clients the library
  constructs itself (the parameterless fallback and the `AddDidWebVh` registration), `HttpClient.Timeout`
  is neutralized (`InfiniteTimeSpan`) so `Timeout` is the sole time authority and values above the
  100-second framework default are honored; a caller-injected `HttpClient` keeps its own `Timeout` as
  an independent cap. A timed-out fetch is a failed fetch (resolution reports `notFound`); cancellation
  via the caller's own token still propagates as `OperationCanceledException` (issue #81 contract),
  even when URI security preflight would otherwise reject the request. Finite timeout values are
  validated at configuration time against `CancellationTokenSource.CancelAfter`'s portable
  `Int32.MaxValue`-millisecond upper bound; larger values are rejected before any fetch starts.

---

## 8. DID Method: did:ethr

### 8.1 Specification

ERC-1056 / DIF ethr-did-resolver — https://github.com/decentralized-identity/ethr-did-resolver/blob/master/doc/did-method-spec.md

### 8.2 DID Format

```
did:ethr:<optional-network>:<ethereum-address-or-public-key>
```

Examples:

- `did:ethr:0xb9c5714089478a327f09197987f16f9e5d936e8a` (mainnet implied)
- `did:ethr:sepolia:0xb9c5714089478a327f09197987f16f9e5d936e8a` (Sepolia testnet)
- `did:ethr:0xaa36a7:0xb9c5714089478a327f09197987f16f9e5d936e8a` (by chain ID hex)

When no network is specified, Ethereum mainnet (chain ID 1) is assumed.

### 8.3 EthereumDIDRegistry Contract

The `EthereumDIDRegistry` smart contract (ERC-1056) is deployed at a well-known address (`0xdCa7EF03e98e0DC2B855bE647C39ABe984fcF21B`) on mainnet and many testnets. It provides:

- **identityOwner(address)** → returns the current owner of the identity
- **changeOwner(address, newOwner)** → transfer ownership
- **changeOwnerSigned(...)** → meta-transaction variant (signed by identity key, submitted by relayer)
- **addDelegate(address, delegateType, delegate, validity)** → add a time-limited delegate key
- **revokeDelegate(address, delegateType, delegate)** → revoke a delegate
- **setAttribute(address, name, value, validity)** → set an attribute (service endpoints, additional keys)
- **revokeAttribute(address, name, value)** → revoke an attribute

All mutations emit events. Resolution replays these events.

### 8.4 Create

did:ethr creation is implicit — any Ethereum key pair is already a valid DID. "Creating" a did:ethr means:

1. If `ExistingKey` is provided, validate that `ExistingKey.KeyType == Secp256k1` and use
   `ExistingKey.PublicKey`. Otherwise, generate a new secp256k1 key pair, copy its public key,
   and deterministically dispose the generated pair before continuing so private material is
   zeroized as soon as it is no longer needed.
2. Derive the Ethereum address from the public key (keccak256 hash, take last 20 bytes, checksum-encode).
3. The DID is `did:ethr:<network>:<address>`.
4. The default DID Document has a single secp256k1 verification method for the controller address.
5. No on-chain transaction needed.

```csharp
public sealed record DidEthrCreateOptions : DidCreateOptions
{
    /// The Ethereum network for the DID (e.g., "mainnet", "sepolia", "polygon").
    /// Determines the network identifier in the DID string and the RPC endpoint used.
    public required string Network { get; init; }

    /// Optional: wrap an existing secp256k1 key instead of generating a new one.
    /// When provided, the Ethereum address is derived from ExistingKey.PublicKey.
    /// ExistingKey.KeyType must be Secp256k1 (validated at creation time).
    public ISigner? ExistingKey { get; init; }
}
```

### 8.5 Resolve

1. Parse the DID, extract the network identifier and address, and validate historical options
   before selecting or calling an RPC client. `versionId` MUST be a canonical unsigned decimal
   block number. `versionTime` MUST use normalized UTC `yyyy-MM-dd'T'HH:mm:ss'Z'` form.
   `versionId` and `versionTime` are mutually exclusive. Any violation returns
   `resolutionMetadata.error = "invalidOptions"` without an RPC request. `invalidOptions`
   is defined by the DID Resolution specification rather than DID Core 1.0.
2. Select the appropriate RPC endpoint and call `changed(address)` to find the latest asserted
   history block. The return value MUST be canonical lowercase `0x` hex containing exactly one
   32-byte ABI word and MUST decode without uint256 narrowing; malformed or oversized values fail
   closed.
3. Walk the ERC-1056 `previousChange` chain. For each asserted block, query `eth_getLogs` with
   the registry address, the three supported event signatures, and the indexed identity topic.
   Finalized-event caching is an explicit opt-in performance optimization and is disabled by
   default. When enabled and the RPC client supports the optional finalized-block capability,
   first query `eth_getBlockByNumber("finalized")`. Cache validated raw log blocks at or below
   that watermark under `(chainId, registryAddress, identityAddress)`. On later resolution, still
   call `changed(identity)` and walk every block above the cached watermark, then splice the
   cached prefix only when its first block exactly matches the live `previousChange` pointer.
   Never place a block above the finalized watermark in the indefinite cache. If the chain or
   endpoint does not support the finalized tag, or returns a malformed finalized block (for
   example a duplicate or undecodable member), perform the complete uncached walk. Cache entries
   MUST remain within the existing 5,000-event and 32 MiB per-resolution bounds. The cache MUST be
   resolver-owned (not a caller-writable shared cache), MUST have a 64 MiB aggregate size limit,
   MUST skip identities with no reusable finalized event prefix, and MUST NOT replace an entry with
   one carrying a lower finalized watermark during concurrent resolutions.
4. Treat every fetched block as one atomic, untrusted input set:
   - reject an empty block or any null/unparseable log;
   - require every log to come from the configured registry and every parsed event to match the
     requested identity and asserted block;
   - reject a `previousChange` that points forward;
   - require canonical lowercase JSON-RPC quantities and a present `logIndex`; reject duplicate
     indices and replay unique indices in ascending order (indices need not be contiguous);
     reject logs explicitly marked `removed: true`, treat an omitted optional `removed` member as
     not explicitly removed, and reject a present `removed` member unless it is Boolean;
   - after ordering, require the first event's `previousChange` to point strictly earlier than
     the current block and every subsequent same-block event to point exactly to the current
     block;
   - validate full 256-bit ABI words before narrowing dynamic byte offsets or lengths.
   The default RPC client maps every malformed result to `EthereumInteractionException` with
   fixed text. This covers wrong JSON types, duplicate member names, and unpaired UTF-16
   surrogates in member names or string values (issue #145). `System.Text.Json` builds a result
   object's member dictionary, and decodes its strings, lazily on first access, so the client
   forces both at its own boundary.
   Any violation fails closed as `notFound`; a valid authorization event MUST NOT survive beside
   a malformed revocation or deactivation event.
   Cached blocks are untrusted input too: store frozen raw `EthereumLogEntry` values rather than
   pre-trusted typed events, and run every cache read through this exact validation choke point.
   A cached block sequence MUST match the asserted `previousChange` chain through genesis, and
   every cached block MUST be at or below its recorded finalized watermark. Corrupt cached data
   fails closed as `internalError` under the current RPC-infrastructure error mapping.
   Before decoding cached ABI data, enforce the aggregate raw cache-byte bound so a malformed entry
   cannot allocate an oversized decoded buffer before the limit is checked.
5. For historical resolution, select events at or before the canonical `versionId`, or compare
   event-block timestamps against the canonical `versionTime`. Timestamps for ascending event
   blocks MUST be canonical quantities and MUST NOT decrease. Equal whole-second timestamps are
   valid for distinct block numbers, including on EVM-compatible chains that truncate a
   higher-resolution host timestamp; resolution returns only a valid chronological prefix. Report
   adjacent version metadata from the selected history.
   `didDocumentMetadata` mirrors the reference resolver (issue #117): `versionId` is the block
   number of the last applied change and `updated` its block time whenever at least one change
   applies (current and historical resolution alike); on historical queries with a later change,
   `nextVersionId` carries the adjacent next change block and `nextUpdate` its block time.
   Ethereum block timestamps are ISO 8601 UTC without sub-second resolution (e.g.
   `2021-03-22T18:14:29Z`); `nextUpdate`, `Created`, and `Updated` are emitted in exactly that
   string form. The Core model preserves optional fractional precision when serializing
   `VersionTime`, because other DID methods can use it to identify a distinct version. Timestamp
   deserialization requires an explicit UTC or numeric offset and normalizes the value to UTC;
   `ToPropertyDictionary` exposes the same UTC strings. An unregistered DID (no events) omits all
   four fields; a `versionId=0` query on a DID with later history omits `versionId`/`updated`
   but reports `nextVersionId`/`nextUpdate`. Block timestamps already fetched during resolution (the `versionTime` walk, the
   requested `versionId` block) are reused; otherwise at most two additional
   `eth_getBlockByNumber` calls run under the same overall resolution deadline. A node-supplied
   timestamp beyond the representable range (after 9999-12-31T23:59:59Z) fails closed as
   `internalError` instead of silently wrapping to a pre-1970 instant.
   Resolution checks the monotonic elapsed budget at RPC boundaries and before returning a
   DID Document, even if timer cancellation has yet to arrive. Expiry returns `internalError`
   with the resolution timeout message. Pending RPC waits use the linked cancellation token,
   and caller cancellation takes precedence.
6. Replay selected events chronologically to build the DID Document:
   - Each `DIDOwnerChanged` updates the controller.
   - Each `DIDDelegateChanged` adds/removes delegate verification methods (checking `validity` expiration against current block).
   - Each `DIDAttributeChanged` adds/removes attributes:
     - `did/pub/<keyType>/<purpose>/<encoding>` → verification method (with `publicKeyJwk`
       or `publicKeyMultibase` when the encoding provides full key material). Key material the
       declared algorithm cannot decode drops that one verification method. This includes a
       secp256k1 value that is not a point on the curve, an Ed25519, X25519 or Multikey value of the
       wrong length, and a Multikey whose codec NetDid does not know. Values are checked before they
       are base58-encoded, because the encoder is quadratic in its input. ethr-did-resolver keeps
       wrong-length and unknown-codec keys, so a `#delegate-N` it lists can be absent in NetDid; the
       numbering of the others still matches. A `did/pub/` name must match the reference grammar
       `^did\/(pub|svc)\/(\w+)(\/(\w+))?(\/(\w+))?$` (ASCII `\w`) to become a key; any other `did/pub/`
       name is counted but builds nothing, as in the reference. `UpdateAsync` with `AddAttributes`
       applies the same function before any RPC and refuses a `did/pub/` attribute it would not
       publish, so a write never pays for a key its name or value keeps out of the document;
       `RemoveAttributes` is unrestricted. Update also refuses additions in the same Update that sets
       the zero owner (which deactivates the DID) and a validity under one second (recorded as already
       expired). Additions to an already deactivated DID are sent, as ERC-1056 allows, and appear only
       if the DID is reactivated.
     - `did/svc/<serviceType>` → service endpoint. As in ethr-did-resolver, only names matching
       `^did/svc/(\w+)(/\w+)?(/\w+)?$` become services, typed by the first segment, while every
       `did/svc/` event still counts toward the `#service-N` index. The value is decoded as strict
       UTF-8 (skipped otherwise), then as JSON with the raw string as fallback; a duplicate member
       keeps its last value at its first position, as `JSON.parse` does. Only shapes DID Core §5.4
       can represent are kept (a URI, a map, or a non-empty set of URIs and maps); anything else
       drops that one service (issue #145).
   - bytes32 names and delegate types are decoded as strict UTF-8 with trailing NULs trimmed,
     like the reference `bytes32toString`, and prefixes are matched ordinally. An event whose
     label is not valid UTF-8 is parsed as a `FilteredEvent`: it links the history walk but is
     filtered out of the history, so it is not counted and sets no `versionId`, `updated` or
     `nextVersionId` (issue #145).
7. Return the assembled DID Document.

**Note on key material representations**: The default (implicit) VM for a did:ethr uses
`EcdsaSecp256k1RecoveryMethod2020` with only a `blockchainAccountId` — the Ethereum address,
not the full public key. This is sufficient for ecrecover-based signature verification but
is NOT compatible with `IVerificationMethodResolver`, which requires extractable public key
bytes. VMs added via `setAttribute` with `did/pub/Secp256k1/veriKey/publicKeyJwk` produce
VMs with full key material that work through the standard verification path. For ZCAP use
cases, ensure the signing key has been registered on-chain with full public key encoding.

### 8.6 Update

Updates are on-chain transactions, submitted sequentially in a fixed order — revocations,
then additions, then (always last) the owner change, because `changeOwner` strips the
current key's authority over any subsequent operation:

```csharp
public sealed record DidEthrUpdateOptions : DidUpdateOptions
{
    // Add/remove service endpoints (did/svc/<type> attributes). The type is an ASCII bytes32
    // label; the endpoint is written as UTF-8 and must be well-formed UTF-16 (an unpaired
    // surrogate throws ArgumentException before any RPC traffic instead of being written as
    // EF BF BD on-chain; issue #145). The type must be one [A-Za-z0-9_]+ segment and the
    // endpoint a value the resolver keeps (§8.5), or the call throws before any RPC traffic.
    public IReadOnlyList<DidEthrServiceAttribute>? AddServices { get; init; }
    public IReadOnlyList<DidEthrServiceAttribute>? RemoveServices { get; init; }

    // Add/revoke time-limited delegate keys ("veriKey", "sigAuth")
    public IReadOnlyList<DidEthrDelegate>? AddDelegates { get; init; }
    public IReadOnlyList<DidEthrDelegate>? RevokeDelegates { get; init; }

    // Raw ERC-1056 attributes — most importantly did/pub/<alg>/<purpose>/<encoding>
    // entries that publish FULL key material (see the §8.5 note): the implicit
    // blockchainAccountId controller VM cannot serve extractable key bytes. A did/svc/ name
    // added here is still a service: its name and value must meet the AddServices rules
    // (issue #145). RemoveAttributes can revoke any value already on-chain.
    public IReadOnlyList<DidEthrAttribute>? AddAttributes { get; init; }
    public IReadOnlyList<DidEthrAttribute>? RemoveAttributes { get; init; }

    // Change owner — transfers the update authority; always submitted last.
    // 0x000…000 performs a DEACTIVATION (see §8.7); prefer DeactivateAsync for that.
    public string? NewOwnerAddress { get; init; }

    // Signs the transactions (direct path) or the ERC-1056 0x19 0x00 operation
    // payloads (meta path). IRecoverableDigestSigner (NetCrypto ≥ 1.4.0) because
    // Ethereum needs recoverable ECDSA over a caller-computed keccak digest — the
    // general-purpose ISigner hashes internally and returns no recovery id. The seam
    // keeps HSM/key-store-held keys usable without extractable private material.
    public required IRecoverableDigestSigner ControllerKey { get; init; }

    // Meta-transaction mode: ControllerKey signs payloads, Relayer pays the gas.
    public bool UseMetaTransaction { get; init; } = false;
    public IRecoverableDigestSigner? Relayer { get; init; }   // required when UseMetaTransaction
}

public sealed record DidEthrDelegate
{
    public required string DelegateType { get; init; }  // e.g., "veriKey", "sigAuth"
    public required string DelegateAddress { get; init; }
    public TimeSpan Validity { get; init; } = TimeSpan.FromDays(365);  // ignored for revocations
}

public sealed record DidEthrServiceAttribute
{
    public required string ServiceType { get; init; }
    public required string ServiceEndpoint { get; init; }
    public TimeSpan Validity { get; init; } = TimeSpan.FromDays(365 * 10);
}

public sealed record DidEthrAttribute
{
    public required string Name { get; init; }   // bytes32 label, ≤ 32 UTF-8 bytes
    public required byte[] Value { get; init; }
    public TimeSpan Validity { get; init; } = TimeSpan.FromDays(365 * 10);
}
```

Write-path contract (each property pinned by a test):

1. Update and Deactivate apply the resolver's DID syntax before creating an RPC client or
   signing a transaction. Every operation is validated and its calldata built before RPC traffic.
   The pre-flight `identityOwner(identity)` call rejects a `ControllerKey` that is not the current
   owner before broadcast. The contract's `onlyOwner`/`checkSignature` enforces authorization.
2. Per transaction: nonce → `eth_estimateGas` (+25 % headroom, hard cap; an estimate
   rejection surfaces as the pre-flight failure it is) → EIP-155 sign → broadcast →
   receipt polling. Strictly sequential, no fire-and-forget.
3. One overall write deadline bounds the whole batch and post-transaction readback, including
   pre-flight RPC and signer awaits even when an injected implementation ignores cancellation.
   Monotonic elapsed checks at dependency boundaries stop new RPC and signer calls when the timer
   callback has not yet fired. Post-transaction resolution observes that same write budget and
   its independent resolution limit. Pending awaits still observe timer-driven cancellation.
   Because `WaitAsync` abandons rather than cancels a token-ignoring dependency task, every pending
   cancelable wait carries a
   short-lived, flow-suppressed cancellation monitor while returning bare `WaitAsync`'s task
   unchanged. If cancellation leaves the source still pending, the monitor installs one
   deduplicated source-fault observer with `ExecutionContext` flow suppressed, so a hung task
   cannot pin the abandoning request's ambient state and an orphan that faults later can never
   surface as a `TaskScheduler.UnobservedTaskException` escalation in the host. Completed tasks
   and non-cancelable waits take the bare fast path; normally completing pending waits create
   no persistent source-observer state and never touch its table or lock. Once transaction
   submission begins, every
   failure exit reports two non-overlapping evidence sets through `Exception.Data`:
   - `DidEthrMethod.LandedTransactionsKey`: hashes with observed receipts, including reverted
     transactions (confirmed on-chain and gas/nonce-consuming even though the operation failed);
   - `DidEthrMethod.InFlightTransactionsKey`: locally computed hashes that may have been
     broadcast but have no observed receipt.
   Send-response loss, receipt-poll failure, caller cancellation, and the internal deadline
   preserve the in-flight hash so callers can query it before retrying. Mempool acceptance is
   never mislabeled as confirmation. A matching receipt already observed at expiry remains
   confirmed evidence, including if it reports an on-chain revert. Confirmation requires the
   receipt hash to match the locally computed submitted hash. Dependency-controlled exception
   metadata is never promoted to evidence. Evidence is projected onto a fresh library-owned
   exception rather than writing through a dependency's potentially hostile `Exception.Data`.
   Carrier construction also does not read virtual diagnostic properties from the dependency
   exception; the original exception is retained only as the inner cause.
   Caller cancellation retains priority and its exception type. An
   `OperationCanceledException` from an RPC or signer await observed before budget expiry
   retains its dependency classification. At or after budget expiry it is reported as a
   write deadline failure even if timer delivery is pending.
   Validation and pre-flight failures before a local transaction hash exists do not promise
   either evidence key.
4. Meta-transactions fetch the contract nonce per operation with the generation-correct
   key: the modern registry reads `nonce[identityOwner(identity)]` for every method; the
   legacy (`LegacyNonce = true`) registry reads `nonce[identity]` for attribute methods.
   The contract nonce makes every signed payload single-use (replays revert) — with two
   inherent ERC-1056 caveats, both verified against real bytecode:
   - On a **legacy** registry, `checkSignature` increments `nonce[identity]` while the
     owner/delegate preimages read `nonce[identityOwner]`. After an ownership transfer those
     slots diverge and the preimage nonce is never incremented, so the calldata replays
     indefinitely. NetDid **refuses** to sign owner/delegate meta-transactions in that state;
     attribute operations are unaffected because they read the incremented slot.
   - The preimage binds the registry **address** but no chain id, and one registry address
     serves several chains in `KnownNetworks`. A meta-transaction is therefore replayable on
     a sibling chain where the identity's nonce matches. This is not client-fixable and is
     documented as an inherent trust property of the method.
5. `DidUpdateResult` reports transaction hashes in `Artifacts["transactions"]` and
   update-authority evidence: `AuthorizationChange`/`UpdateKeyChange` flip only on an owner
   change; `RevealedUpdateKeys`/`EffectiveUpdateKeys` carry lowercase account addresses —
   did:ethr's canonical authority form.

### 8.7 Deactivate

Set the owner to `0x0000000000000000000000000000000000000000` (null address) via the same
write pipeline (direct or meta-transaction). The DID then resolves to a stripped document
with `deactivated: true`, and `DidDeactivateResult.Success` reports what the chain says
post-transaction, not what was submitted. Historical resolution still reaches
pre-deactivation states.

> **Deactivation is not enforced as a lock, contrary to the method spec.** The did:ethr
> specification states that zeroing the owner "is irreversible" and that "no further changes
> to the DID document are possible". The deployed registry does not implement that:
> `identityOwner()` is `owner != address(0) ? owner : identity`, so a zero owner slot resolves
> back to the **identity address**. An EOA identity whose key still exists can therefore write
> again, and a later non-zero `DIDOwnerChanged` clears the `deactivated` flag entirely.
> Verified against real 1.3.0 bytecode (`DeactivationRealityTests`); NetDid documents the
> observed contract behavior rather than repeating the spec's stronger claim. Deactivation is
> terminal only when no party can act as the identity address. Callers needing a hard
> guarantee must transfer ownership to a provably unusable address, or destroy the identity
> key as part of the procedure.

```csharp
public sealed record DidEthrDeactivateOptions : DidDeactivateOptions
{
    /// Signs the changeOwner transaction that transfers ownership to the null address.
    public required IRecoverableDigestSigner ControllerKey { get; init; }

    /// Meta-transaction mode: ControllerKey signs the payload, Relayer pays the gas.
    public bool UseMetaTransaction { get; init; } = false;
    public IRecoverableDigestSigner? Relayer { get; init; }
}
```

### 8.7a Registry deployment (private chains)

Public networks use the existing well-known deployments (`KnownNetworks`). For private or
consortium EVM chains,
`Erc1056Registry.DeployAsync(rpc, deployerKey, chainId, legacy = false)` deploys the registry
through the same transaction pipeline, using creation bytecode
vendored verbatim from the official MIT-licensed npm artifacts (`ethr-did-registry@1.3.0`
modern; `@0.0.3` legacy — the mainnet `0xdCa7EF03…` generation) with the keccak256 of each
embedded artifact pinned by a unit test. `chainId` is the caller-selected EIP-155 replay
binding; the method cross-checks it against the node's `eth_chainId` and aborts before signing
if they disagree. Ambiguous deployment failures expose confirmed and in-flight hashes through
the same `DidEthrMethod.LandedTransactionsKey` and `InFlightTransactionsKey` contract as
Update/Deactivate, so a caller can query the first deployment before retrying at a new nonce.

### 8.8 Ethereum RPC Abstraction

```csharp
public interface IEthereumRpcClient
{
    // ── Used by Create + Resolve ─────────────────────────────────────────────
    Task<string> CallAsync(string to, string data, CancellationToken ct = default);
    Task<IReadOnlyList<EthereumLogEntry>> GetLogsAsync(EthereumLogFilter filter, CancellationToken ct = default);
    Task<ulong> GetBlockNumberAsync(CancellationToken ct = default);
    Task<ulong> GetChainIdAsync(CancellationToken ct = default);
    /// eth_getBlockByNumber — required for VersionId / VersionTime resolution.
    Task<ulong> GetBlockTimestampAsync(ulong blockNumber, CancellationToken ct = default);

    // ── Used by Update / Deactivate ──────────────────────────────────────────
    Task<string> SendRawTransactionAsync(byte[] signedTransaction, CancellationToken ct = default);
    /// eth_getTransactionCount with the "pending" block tag.
    Task<ulong> GetTransactionCountAsync(string address, CancellationToken ct = default);
    Task<ulong> GetGasPriceAsync(CancellationToken ct = default);
    /// null while the transaction is pending/unknown; receipts must echo the
    /// requested hash and carry a Byzantium status (0x0/0x1).
    Task<EthereumTransactionReceipt?> GetTransactionReceiptAsync(string transactionHash, CancellationToken ct = default);
    /// to == null estimates a contract-creation transaction.
    Task<ulong> EstimateGasAsync(string from, string? to, string data, CancellationToken ct = default);
}

/// Creates (and caches) one IEthereumRpcClient per network, so a multi-network
/// configuration can never query the wrong chain.
public interface IEthereumRpcClientFactory
{
    IEthereumRpcClient GetOrCreate(EthereumNetworkConfig network);
}

public sealed record EthereumNetworkConfig
{
    public required string Name { get; init; }             // "mainnet", "sepolia", "polygon", etc.
    public required string RpcUrl { get; init; }
    public string? ChainId { get; init; }                  // hex; auto-detected via eth_chainId if null
    public required string RegistryAddress { get; init; }  // ERC-1056 registry — no default
    /// Contracts predating ethr-did-registry 0.0.3 track meta-transaction nonces
    /// differently. Mirrors the JS resolver's `legacyNonce` field.
    public bool LegacyNonce { get; init; } = false;
}
```

The consumer provides one or more `EthereumNetworkConfig` entries. The library selects the config based on the network segment of the DID being resolved or updated.

`KnownNetworks` ships the twelve deployments from the JS reference resolver's `deployments.ts`
with registry address, chain ID, and `legacyNonce` pre-populated; only `RpcUrl` is left empty, so
a caller starts from `KnownNetworks.Sepolia with { RpcUrl = "…" }` rather than transcribing
registry addresses. `KnownNetworks.Find(nameOrChainId)` backs both that lookup and
`EthrIdentifier.ChainId`, giving network metadata one source of truth. Networks outside the
catalogue are supplied directly as `EthereumNetworkConfig`.

Client construction has two paths: `DefaultEthereumRpcClientFactory` (DI — resolves the named
`HttpClient` `"ethr-{network}"` registered by `AddDidEthr`) and
`DefaultEthereumRpcClientFactory.CreateDirect(networks)` for samples, CLI tools, and tests.

### 8.9 Endpoint Requirements and Auto-Configuration (issue #119)

1. The configured `RpcUrl` MUST serve historical `eth_getLogs` (archive-grade). Resolution
   replays the identity's complete ERC-1056 event history, which can reach arbitrarily far
   back; a pruned/non-archive endpoint causes resolution to fail closed
   (`IncompleteEventHistoryException` → `resolutionMetadata.error = "internalError"` with the
   pruned-node message), never to return a silently truncated document. This requirement is
   documented at every point a user supplies an `RpcUrl` (`EthereumNetworkConfig.RpcUrl`,
   `KnownNetworks`, both `AddDidEthr` overloads, README did:ethr section, README DI section).
2. `EthrRpcAutoConfig.ConfigureAsync(candidateEndpoints?, logger?, perEndpointTimeout?, ct)`
   is the opt-in batteries-included bootstrap. It lives in `NetDid.Method.Ethr` (no separate
   package, no added dependencies) and returns ready-to-use `EthereumNetworkConfig`s in
   `KnownNetworks.All` catalogue order, suitable for `DidEthrMethod` or `AddDidEthr`.
   - Candidate input is a map of `KnownNetworks` name or hex chain ID → ordered candidate
     URLs; `null` uses the built-in `DefaultCandidateEndpoints`. Defaults and probe data
     cover the six official deployments that are live with verifiable probe data —
     mainnet, Sepolia, Gnosis, Polygon, Aurora, Energy Web Chain — each list's head
     verified against the network's historical probe at implementation time. The remaining
     catalogue entries (ARTIS ×2, Polygon Mumbai, Linea Goerli — deprecated/defunct — and
     Holesky/Volta, no verifiable probe data) ship no default and take caller-supplied
     candidates under the UNVERIFIED handling below; issue #119's "without manual RPC
     curation" criterion is deliberately scoped to the six probeable networks — recorded
     on issue #119 itself, with a follow-up issue tracking coverage for the excluded
     entries; the partition (defaults ∪ documented exclusions = `KnownNetworks.All`,
     disjoint) is pinned by test via `EthrRpcAutoConfig.NetworksWithoutDefaults`. The
     caller-supplied map and its lists are snapshotted once at entry inside a cancellable,
     bounded loop (the token is honored before and during materialization; at most 64
     network entries and 16 candidates per network — excess is truncated with a logged
     count, never silently). A hostile enumerator that cancels the caller's token and then
     throws a different exception (cancel-then-throw) still surfaces as
     `OperationCanceledException` — a caller-token-priority catch wraps the enumeration;
     a throw without cancellation stays fail-loud with the enumerator's own exception. Keys matching no known deployment, keys duplicating an
     already-listed network, and candidates that are not absolute http(s) URLs are skipped
     with a logged reason.
   - Per network, candidates are probed sequentially and the first passing endpoint wins.
     A candidate passes when its `eth_chainId` equals the catalogue chain ID AND an
     `eth_getLogs` query with the resolver's own request shape — exact block
     (`fromBlock == toBlock`), topic0 = the ERC-1056 event-signature OR-list
     (`DIDOwnerChanged`/`DIDDelegateChanged`/`DIDAttributeChanged`), topic1 = the probed
     identity, exactly as `DidEthrMethod`'s walker issues per history block, so neither a
     provider range cap nor a wildcard-scan restriction can fail the probe where
     resolution would work — for that network's **earliest verifiable registry event**
     (mainnet: block 7,049,729, 2019-01-11) returns at least one log **matching the probe
     itself** — registry address, ERC-1056 event signature, probed identity topic, and
     the probed block, compared case-insensitively. Probing the earliest event matters: a younger probe
     approves endpoints pruned between the probe and the network's real oldest events,
     which then fail on legitimately old DIDs. A bare count is not evidence: a provider
     that silently clamps `fromBlock` to its retained range, or a hostile endpoint
     fabricating an arbitrary log, must not pass. Probe entries are on-chain-verified
     facts, never fabricated, and are to be aligned with the reference resolver
     maintainer's companion list when published.
   - An endpoint failing any check — wrong chain, empty/non-matching probe logs, transport
     failure, malformed response, or per-endpoint timeout (default 10 s, upper-bounded at
     `CancelAfter`'s ~49.7-day maximum; each underlying request is additionally capped at
     30 s by `DefaultEthereumRpcClient`) — is discarded with a logged, actionable reason,
     and probing continues with the next candidate; a failure during the historical-logs
     step (the real-world "archive requests refused" shape) names the archive cause, not
     just a generic failure. A network with no passing candidate is omitted from the result
     and logged. Caller cancellation (`ct`) aborts the whole run; a per-endpoint timeout
     never does. The deadline bounds asynchronous waits (hard bound against hostile nodes
     via the default client); an in-process client implementation that blocks synchronously
     before returning its task cannot be preempted.
   - Networks without hard-coded probe data are configured after the chain-ID check alone
     and logged as UNVERIFIED for archive depth (fail-open on depth is explicit and logged,
     never silent).
   - Logging is best-effort (a throwing provider cannot break configuration) and uses fixed
     library-owned message text plus bounded values (canonical catalogue network name,
     block numbers, numeric chain IDs, map-entry ordinals, exception **type names** only).
     Endpoints are identified by a sanitized label — scheme + host (+ non-default port) —
     never the raw URL: RPC URLs routinely embed credentials in userinfo, path (provider
     project keys), or query, and none of those parts may reach a log sink on any outcome,
     including success; an unparseable candidate is identified only by its list position.
     Caller-controlled map KEYS are equally never logged raw (CR/LF keys forge log lines,
     huge keys flood, URL-shaped keys carry credentials): skipped entries are identified by
     map ordinal, resolved entries by their canonical catalogue name. Exception objects are
     never handed to the sink — a remote endpoint controls inner-exception text (e.g. a
     duplicate-JSON-key `ArgumentException` quotes the attacker's key) — so endpoint
     response content can never reach logs.
3. Trust scope: probing verifies availability and historical depth only. A passing endpoint
   remains a single untrusted RPC node that can forge a self-consistent event history — the
   method's existing documented integrity property is unchanged by auto-configuration.

---

## 9. DID Document Model

### 9.1 Core Model (W3C DID Core 1.0 Compliant)

```csharp
/// Value object that represents a validated DID string.
/// Construction validates that the string conforms to W3C DID syntax: did:<method>:<method-specific-id>.
/// Illegal states are unrepresentable — if you have a Did, it is syntactically valid.
public readonly record struct Did
{
    public string Value { get; }
    public string Method { get; }
    public string MethodSpecificId { get; }

    public Did(string value)
    {
        if (!DidParser.IsValid(value))
            throw new InvalidDidException(value, $"'{value}' does not conform to W3C DID syntax.");

        Value = value;
        Method = DidParser.ExtractMethod(value)!;
        MethodSpecificId = DidParser.ExtractMethodSpecificId(value)!;
    }

    /// Implicit conversion from string — validates on construction.
    public static implicit operator Did(string value) => new(value);

    /// Implicit conversion to string for interop.
    public static implicit operator string(Did did) => did.Value;

    public override string ToString() => Value;
}

public sealed record DidDocument
{
    public required Did Id { get; init; }
    public IReadOnlyList<string>? AlsoKnownAs { get; init; }

    /// W3C DID Core §5.1.2: controller is a single DID or an ordered set of DIDs.
    /// Serialized as a string when Count == 1, as an array when Count > 1, omitted when null.
    public IReadOnlyList<Did>? Controller { get; init; }

    public IReadOnlyList<VerificationMethod>? VerificationMethod { get; init; }
    public IReadOnlyList<VerificationRelationshipEntry>? Authentication { get; init; }
    public IReadOnlyList<VerificationRelationshipEntry>? AssertionMethod { get; init; }
    public IReadOnlyList<VerificationRelationshipEntry>? KeyAgreement { get; init; }
    public IReadOnlyList<VerificationRelationshipEntry>? CapabilityInvocation { get; init; }
    public IReadOnlyList<VerificationRelationshipEntry>? CapabilityDelegation { get; init; }

    public IReadOnlyList<Service>? Service { get; init; }

    /// JSON-LD @context. Present only when the document is produced as application/did+ld+json.
    /// When set, MUST include "https://www.w3.org/ns/did/v1" as the first entry.
    /// Additional context URIs are appended dynamically based on verification method types:
    ///   - Multikey           → "https://w3id.org/security/multikey/v1"
    ///   - JsonWebKey2020     → "https://w3id.org/security/suites/jws-2020/v1"
    ///   - BBS+ (bbs-2023)    → "https://w3id.org/security/data-integrity/v2"
    ///   - EcdsaSecp256k1...  → "https://w3id.org/security/suites/secp256k1-2019/v1"
    /// The DidDocumentSerializer computes the correct @context automatically from the
    /// verification methods present when producing JSON-LD. Callers may also supply
    /// additional context URIs that are appended after the auto-detected ones.
    /// Null when the document is consumed from or produced as application/did+json.
    public IReadOnlyList<object>? Context { get; init; }

    /// Extension properties not defined in DID Core.
    public IReadOnlyDictionary<string, JsonElement>? AdditionalProperties { get; init; }
}

public sealed class VerificationMethod
{
    public required string Id { get; init; }          // DID URL (validated at deserialization)
    public required string Type { get; init; }        // "Multikey", "JsonWebKey2020", "EcdsaSecp256k1VerificationKey2019"
    public Did Controller { get; init; }               // REQUIRED per W3C DID Core §5.2; MUST be a single string and
                                                       // does NOT default to the subject. Consuming a resolved document
                                                       // that omits it, carries a non-string controller, or duplicates
                                                       // the member throws JsonException (issue #121). default(Did) is a
                                                       // transient pre-contextualization state (did:peer:4) only.
    public string? PublicKeyMultibase { get; init; }   // for Multikey representation
    public JsonWebKey? PublicKeyJwk { get; init; }     // for JWK representation
    public string? BlockchainAccountId { get; init; }  // for did:ethr (CAIP-10 format)
}

/// A verification relationship entry is either a reference (DID URL string) or an embedded
/// verification method — never both, never neither. Construction is restricted to the two
/// factory methods to make illegal states unrepresentable.
public sealed class VerificationRelationshipEntry
{
    /// The referenced DID URL (set when IsReference == true).
    public string? Reference { get; }

    /// The embedded verification method (set when IsReference == false).
    public VerificationMethod? EmbeddedMethod { get; }

    public bool IsReference => Reference is not null;

    private VerificationRelationshipEntry(string? reference, VerificationMethod? embedded)
    {
        Reference = reference;
        EmbeddedMethod = embedded;
    }

    /// Create a reference entry (DID URL pointing to a verification method defined elsewhere).
    public static VerificationRelationshipEntry FromReference(string didUrl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(didUrl);
        return new VerificationRelationshipEntry(didUrl, null);
    }

    /// Create an embedded entry (inline verification method definition).
    public static VerificationRelationshipEntry FromEmbedded(VerificationMethod method)
    {
        ArgumentNullException.ThrowIfNull(method);
        return new VerificationRelationshipEntry(null, method);
    }

    /// Implicit conversion from string for ergonomic reference creation.
    public static implicit operator VerificationRelationshipEntry(string didUrl) => FromReference(didUrl);
}

public sealed class Service
{
    public required string Id { get; init; }          // DID URL (validated at deserialization)
    public required string Type { get; init; }

    /// W3C DID Core §5.4: serviceEndpoint can be a URI string, a map (object),
    /// or an ordered set of URIs and/or maps.
    public required ServiceEndpointValue ServiceEndpoint { get; init; }

    public IReadOnlyDictionary<string, JsonElement>? AdditionalProperties { get; init; }
}

/// Represents the polymorphic serviceEndpoint value per W3C DID Core §5.4.
/// Exactly one variant is set — enforced by private constructor and factory methods.
/// Illegal states (zero variants, multiple variants) are unrepresentable.
public sealed class ServiceEndpointValue
{
    public string? Uri { get; }
    public IReadOnlyDictionary<string, JsonElement>? Map { get; }
    public IReadOnlyList<ServiceEndpointValue>? Set { get; }

    public bool IsUri => Uri is not null;
    public bool IsMap => Map is not null;
    public bool IsSet => Set is not null;

    private ServiceEndpointValue(string? uri, IReadOnlyDictionary<string, JsonElement>? map,
        IReadOnlyList<ServiceEndpointValue>? set)
    {
        Uri = uri;
        Map = map;
        Set = set;
    }

    public static ServiceEndpointValue FromUri(string uri)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(uri);
        return new(uri, null, null);
    }

    public static ServiceEndpointValue FromMap(IReadOnlyDictionary<string, JsonElement> map)
    {
        ArgumentNullException.ThrowIfNull(map);
        return new(null, map, null);
    }

    public static ServiceEndpointValue FromSet(IReadOnlyList<ServiceEndpointValue> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        if (set.Count == 0) throw new ArgumentException("Set must contain at least one entry.", nameof(set));
        return new(null, null, set);
    }

    /// Implicit conversion from string for ergonomic URI creation.
    public static implicit operator ServiceEndpointValue(string uri) => FromUri(uri);
}
```

### 9.2 Serialization & Content Type Negotiation

W3C DID Core §6 defines two distinct JSON-based representations with different production and consumption rules:

|                 | `application/did+ld+json` (JSON-LD)                                                                              | `application/did+json` (plain JSON)                                                                   |
| --------------- | ---------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| **`@context`**  | **Required**. MUST start with `"https://www.w3.org/ns/did/v1"`. Additional contexts auto-computed from VM types. | **Omitted**. `@context` has no normative meaning in plain JSON and MUST NOT be required by consumers. |
| **Properties**  | All DID Core properties + JSON-LD keywords                                                                       | All DID Core properties, no JSON-LD keywords                                                          |
| **When to use** | Interop with JSON-LD processors, Linked Data ecosystems, Verifiable Credentials                                  | Lightweight consumers, REST APIs, internal storage                                                    |

NetDid supports **both** representations. The `DidDocumentSerializer` selects the correct production rules based on a `DidRepresentationContentType` parameter:

```csharp
/// The two W3C-defined DID Document content types.
public static class DidContentTypes
{
    public const string JsonLd = "application/did+ld+json";
    public const string Json   = "application/did+json";
}

public static class DidDocumentSerializer
{
    /// Produce the DID Document as a JSON string in the specified representation.
    /// - JsonLd: includes @context (auto-computed from VM types), all JSON-LD keywords
    /// - Json:   omits @context and any JSON-LD-only properties
    /// Caller options are honored for formatting (WriteIndented, Encoder) and are locked on
    /// first use; NetDid's converters always apply first (a caller TypeInfoResolver cannot
    /// replace them), so the output is always a DID document under the production rules.
    /// publicKeyJwk is written with its RFC 7517/7518/8037 public members only (kty required);
    /// private members are never emitted.
    /// Every string written must be well-formed UTF-16, and every caller JsonElement written
    /// (extensions, @context objects, serviceEndpoint maps) must decode cleanly. A string
    /// holding an unpaired surrogate, or a JsonElement holding ill-formed UTF-8 or an escaped
    /// lone surrogate, throws ArgumentException; the JSON writer would otherwise publish U+FFFD
    /// in its place while reporting success (issue #145). DID values are syntax-checked ASCII.
    /// @context entries must be strings or JsonElements, and a service's AdditionalProperties
    /// must not use a reserved name (id, type, serviceEndpoint).
    public static string Serialize(DidDocument doc, string contentType = DidContentTypes.JsonLd,
        JsonSerializerOptions? options = null);

    /// Produce the DID Document as UTF-8 bytes.
    public static byte[] SerializeToUtf8(DidDocument doc, string contentType = DidContentTypes.JsonLd,
        JsonSerializerOptions? options = null);

    /// Consume (deserialize) a DID Document from JSON.
    /// Per W3C DID Core §6.2 (JSON consumption): MUST NOT require @context.
    /// Per W3C DID Core §6.3 (JSON-LD consumption): MUST verify @context when
    /// the input is known to be application/did+ld+json.
    /// Malformed JSON throws JsonException. This covers duplicate members, a missing or
    /// non-string VM controller, a malformed publicKeyJwk, a publicKeyJwk whose member names
    /// differ only in letter case, that has a name IdentityModel recognizes but does not consume
    /// exactly (a wrong-case parameter, keys, priv, pub), or whose modeled parameters do not read
    /// exactly as written (IdentityModel reads JWK names case-insensitively and can read a nested
    /// object's members as top-level ones; RFC 7517 compares names exactly; local hardening),
    /// an unpaired UTF-16 surrogate
    /// (escaped or raw) in any member name or value, and ill-formed UTF-8 bytes (issues #121,
    /// #145). It also covers shapes DID Core does not allow: a VM or service whose id or type
    /// is missing or not a string; a null or non-object entry in verificationMethod or
    /// service; a non-string alsoKnownAs entry; a blank or non-string/non-object relationship
    /// entry; and a serviceEndpoint that is missing, blank, an empty set, or a set nested in
    /// a set (W3C DID Core §5.4). A service type given as a set of strings is not supported.
    /// Any other JSON-access failure on hostile input also maps to JsonException, never a raw
    /// BCL exception. Every string is decoded once on the way in, extension values included,
    /// so a document that deserializes can always be serialized again. A DID-valued member
    /// that is not a valid DID throws InvalidDidException.
    public static DidDocument Deserialize(string json, string? contentType = null);
    public static DidDocument Deserialize(ReadOnlySpan<byte> utf8Json, string? contentType = null);
}
```

**Default content type**: `application/did+ld+json` (JSON-LD) is the default for production because it carries the richest semantic information and is required by most DID-consuming ecosystems (Verifiable Credentials, ZCAP-LD, Data Integrity Proofs). Callers who need plain JSON explicitly pass `DidContentTypes.Json`.

**Authoring text fidelity (issue #145).** `Utf8JsonWriter`, `JsonSerializer`, and `Encoding.UTF8` all replace an unpaired UTF-16 surrogate with U+FFFD without raising an error. NetDid never publishes text altered that way. Every authoring path checks the caller text it writes and throws `ArgumentException` instead. That includes both modeled strings and the contents of caller-supplied `JsonElement` values, whose member names and strings are decoded before they are written. This covers the DID document serializer (did:webvh state and `did.json`, did:peer:4 Create), did:webvh log-entry parameters and witness proofs, did:peer:2 service blocks, and did:ethr service endpoints. A check runs where the value is written, so it sees exactly the text that is published.

The service endpoint model enforces W3C DID Core §5.4 itself: `ServiceEndpointValue.FromUri` rejects a blank URI, and `FromSet` copies its entries and rejects an empty set, a null entry, or a nested set. A shape the reader rejects therefore cannot be built and published by any producer. Before this, did:peer:4 Create could return a DID whose own resolution failed. did:peer:2 and did:peer:4 resolution decode the embedded JSON as strict UTF-8, matching Core's span overload. A did:peer:2 service block is consumed under the same rules as a DID document. Duplicate members, undecodable text, a reserved or colliding key after abbreviation expansion, a non-string `t` or `id`, or a missing `s` each make resolution fail with `invalidDid`. did:peer:2 Create rejects the same collisions on the way in. On write, a null required member (VM or service `id`/`type`, an `alsoKnownAs` entry), a null list entry, or a duplicate member name from a custom-comparer dictionary throws `ArgumentException`. NetDid therefore never emits a shape its own reader rejects (issue #145).

### 9.3 W3C DID Core Normative Requirements on the Document

**Data model requirements** (enforced at construction, independent of representation):

- `id` MUST be a valid DID. The `Did` value object (a `readonly record struct`) validates W3C DID syntax at construction — if a `Did` exists, it is syntactically valid. This makes invalid DIDs unrepresentable in the type system. The syntax regexes anchor with `\z` (not `$`, which in .NET also matches before a trailing newline). DID URL path, params, query and fragment, and relative DID URLs, follow the RFC 3986 character sets that DID Core §3.2 references (issue #145).
- Consumption and production both enforce DID Core id and URI syntax (issue #145):
  - verification method ids and relationship references are absolute or relative DID URLs (§5.2, §3.2.2). A relative DID URL "MAY contain relative path components, query parameters, and fragment identifiers" (`#key-1`, `/keys/1`, `keys/1#k`, `?versionId=1#key-1`); a network-path reference (`//host/x`) is rejected because it replaces the DID and so never names a resource of this document;
  - service ids are URIs (absolute, or relative DID URLs) and unique (§5.4);
  - ids are compared after RFC 3986 §5 reference resolution against the DID, as §3.2.2 requires (scheme `did`, authority `<method>:<method-specific-id>`, empty path: a relative path merges to `/path`, dot segments are removed). `keys/1#k`, `/keys/1#k` and `<did>/keys/1#k` are one id. One documented compatibility exception: the bare shorthand, one plain segment `x` (issue #136), means `#x`, where RFC 3986 alone gives `<did>/x`. Duplicate detection, fragment and `?service=` dereferencing, and `DefaultVerificationRelationshipResolver` share this one comparison (`DidParser.ComparableId`). It never builds `<did>…`, so the cost follows the ids, not the DID: a did:peer DID embeds its whole document and can be megabytes long;
  - serviceEndpoint strings and `alsoKnownAs` entries are URIs (§5.4, §5.1.3). An absolute URI follows RFC 3986 `scheme ":" hier-part`, with `[` and `]` only around an IP-literal host (an IPv6 address or IPvFuture) and `//` always starting an authority.

  The bare shorthand has no `:`, `/`, `?` or `#` and is never `.` or `..`, so every real relative reference keeps its RFC 3986 meaning. A violation throws `JsonException` on read and `ArgumentException` on write. did:peer:2, which builds documents without serializing them, applies the same producer checks on Create (`ArgumentException`) and Resolve (`invalidDid`). did:peer:2 and did:peer:4 Create read the caller's input once and return the document the minted DID resolves to (did:peer:2 resolves the DID it encoded; did:peer:4 parses the JSON it hashed), so a caller collection that reads differently twice can never make Create report a document other than the one its DID encodes.
- `controller`, when present, MUST be a list of valid `Did` values. Serialized as a string when Count == 1, as an array when Count > 1, omitted when null.
- `verificationMethod[*].id` MUST be a valid DID URL.
- `verificationMethod[*].controller` MUST be a valid `Did`.
- `service[*].id` MUST be a valid DID URL.
- `service[*].serviceEndpoint` MUST be exactly one of: a URI string, a map, or an ordered set of URIs/maps (§5.4). The `ServiceEndpointValue` type enforces this via factory methods (`FromUri`, `FromMap`, `FromSet`) — the private constructor makes it impossible to construct an instance with zero or multiple variants set.
- Verification relationship entries are either a reference string (DID URL) or an embedded `VerificationMethod`, never both and never neither. The `VerificationRelationshipEntry` type enforces this via `FromReference` and `FromEmbedded` factory methods.
- All properties follow the registered names in the DID Specification Registries.

**JSON-LD production requirements** (§6.3, `application/did+ld+json`):

- `@context` MUST be present and MUST include `"https://www.w3.org/ns/did/v1"` as the first element. Additional context URIs are computed dynamically from the verification method types present in the document.
- All JSON-LD keywords (`@context`, `@type`, etc.) MUST be serialized correctly.

**Plain JSON production requirements** (§6.2, `application/did+json`):

- `@context` MUST NOT be included in the serialized output. The property has no normative meaning in the plain JSON representation.
- All DID Core properties MUST be serialized as defined in the DID Core data model.

**Consumption requirements**:

- A conforming consumer of `application/did+json` MUST NOT require `@context`. If `@context` is present, it MAY be ignored.
- A conforming consumer of `application/did+ld+json` MUST verify the presence and correctness of `@context`.

---

## 10. Resolver Architecture

### 10.1 Composite Resolver

```csharp
public sealed class CompositeDidResolver : IDidResolver
{
    private readonly IReadOnlyDictionary<string, IDidMethod> _methods;
    private readonly ILogger<CompositeDidResolver> _logger;

    public CompositeDidResolver(IEnumerable<IDidMethod> methods, ILogger<CompositeDidResolver>? logger = null)
    {
        _methods = methods.ToDictionary(m => m.MethodName);
        _logger = logger ?? NullLogger<CompositeDidResolver>.Instance;
        _logger.LogDebug("Initialized with methods: {Methods}", string.Join(", ", _methods.Keys));
    }

    public bool CanResolve(string did)
    {
        var method = DidParser.ExtractMethod(did);
        return method is not null && _methods.ContainsKey(method);
    }

    public bool SupportsVersionNumber(string did)
    {
        var method = DidParser.ExtractMethod(did);
        return method is not null && _methods.TryGetValue(method, out var didMethod)
            && didMethod.Capabilities.HasFlag(DidMethodCapabilities.VersionNumber);
    }

    public async Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default)
    {
        if (!DidParser.IsValid(did))
        {
            _logger.LogWarning("Invalid DID syntax: {Did}", did);
            return DidResolutionResult.InvalidDid(did);
        }

        var method = DidParser.ExtractMethod(did);
        if (method is null || !_methods.TryGetValue(method, out var didMethod))
        {
            _logger.LogWarning("Method not supported for DID: {Did}", did);
            return DidResolutionResult.MethodNotSupported(did);
        }

        if (options?.VersionNumber is not null && !didMethod.Capabilities.HasFlag(DidMethodCapabilities.VersionNumber))
            return DidResolutionResult.InvalidOptions(did);

        _logger.LogDebug("Routing resolution to {Method} for {Did}", method, did);
        return await didMethod.ResolveAsync(did, options, ct);
    }
}
```

### 10.2 Caching Resolver

The cache checks DID syntax and the inner resolver's ordinal capability before looking up a
typed ordinal request. It forwards the capability for DID URL dereferencing. Its key is the
pair of the DID and a deterministic discriminator that length-frames the media type and
version selectors, distinguishes omitted and empty values, and includes the log flag.
Only results containing a DID document are cached.

```csharp
public sealed class CachingDidResolver : IDidResolver
{
    private readonly IDidResolver _inner;
    private readonly IMemoryCache _cache;
    private readonly TimeSpan _ttl;
    private readonly ILogger<CachingDidResolver> _logger;

    public CachingDidResolver(IDidResolver inner, IMemoryCache cache, TimeSpan? ttl = null, ILogger<CachingDidResolver>? logger = null)
    {
        _inner = inner;
        _cache = cache;
        _ttl = ttl ?? TimeSpan.FromMinutes(15);
        _logger = logger ?? NullLogger<CachingDidResolver>.Instance;
    }

    public bool CanResolve(string did) => _inner.CanResolve(did);
    public bool SupportsVersionNumber(string did) => _inner.SupportsVersionNumber(did);

    public async Task<DidResolutionResult> ResolveAsync(string did, DidResolutionOptions? options = null, CancellationToken ct = default)
    {
        if (options?.VersionNumber is not null)
        {
            if (!DidParser.IsValid(did))
                return DidResolutionResult.InvalidDid(did);
            if (!SupportsVersionNumber(did))
            {
                return CanResolve(did)
                    ? DidResolutionResult.InvalidOptions(did)
                    : DidResolutionResult.MethodNotSupported(did);
            }
        }

        var cacheKey = ComputeCacheKey(did, options);

        if (_cache.TryGetValue(cacheKey, out DidResolutionResult? cached))
        {
            _logger.LogDebug("Cache hit for {Did}", did);
            return cached!;
        }

        _logger.LogDebug("Cache miss for {Did}, resolving", did);
        var result = await _inner.ResolveAsync(did, options, ct);
        if (result.DidDocument is not null)
            _cache.Set(cacheKey, result, _ttl);

        return result;
    }

    private static (string Did, string? Options) ComputeCacheKey(string did, DidResolutionOptions? options) =>
        (did, options?.GetCacheDiscriminator());
}
```

### 10.3 DID Parser

```csharp
public static class DidParser
{
    /// Validate a DID string conforms to W3C DID syntax: did:<method>:<method-specific-id>
    public static bool IsValid(string did);

    /// Extract the method name from a DID string. Returns null if invalid.
    public static string? ExtractMethod(string did);

    /// Extract the method-specific identifier.
    public static string? ExtractMethodSpecificId(string did);

    /// Parse a DID URL (DID + optional path, query, fragment).
    public static DidUrl? ParseDidUrl(string didUrl);
}

public sealed record DidUrl
{
    public required Did Did { get; init; }
    public string? Path { get; init; }
    public string? Query { get; init; }
    public string? Fragment { get; init; }
    public string FullUrl => /* reconstruct */;
}
```

### 10.4 DID URL Dereferencer

W3C DID Core §7.2 defines DID URL Dereferencing as a distinct function from DID Resolution. While resolution takes a DID and returns a full DID Document, dereferencing takes a DID URL (which may include path, query, and/or fragment components) and returns the specific resource identified by that URL.

NetDid provides a standard `IDidUrlDereferencer` interface that implements the W3C §7.2 function signature:

```csharp
public interface IDidUrlDereferencer
{
    /// Dereference a DID URL to the resource it identifies.
    ///
    /// Per W3C DID Core §7.2, the inputs are:
    ///   - didUrl: A conformant DID URL (DID + optional path, query, fragment)
    ///   - options: DID URL dereferencing options (accept content type, etc.)
    ///
    /// The output is:
    ///   - DereferencingMetadata: metadata about the dereferencing process (contentType, error)
    ///   - ContentStream: the resource (VerificationMethod, Service, DID Document, or byte[])
    ///   - ContentMetadata: metadata about the content (same structure as DidDocumentMetadata)
    Task<DidUrlDereferencingResult> DereferenceAsync(
        string didUrl,
        DidUrlDereferencingOptions? options = null,
        CancellationToken ct = default);
}

public sealed record DidUrlDereferencingResult
{
    /// Metadata about the dereferencing process itself.
    /// Contains contentType (required on success) and error (if dereferencing failed).
    public required DereferencingMetadata DereferencingMetadata { get; init; }

    /// The dereferenced resource. Null when an error occurs.
    /// May be a VerificationMethod, Service, DidDocument, or raw byte[] depending on the DID URL.
    /// For service endpoint redirects, this is the constructed URL string.
    public object? ContentStream { get; init; }

    /// Metadata about the content (equivalent to didDocumentMetadata when the
    /// content is a full DID Document, empty otherwise).
    public IReadOnlyDictionary<string, object>? ContentMetadata { get; init; }

    // Factory methods used by DefaultDidUrlDereferencer:

    public static DidUrlDereferencingResult Error(string errorCode) => new()
    {
        DereferencingMetadata = new DereferencingMetadata { Error = errorCode }
    };

    public static DidUrlDereferencingResult Success(
        object content, string contentType, DidDocumentMetadata? metadata = null) => new()
    {
        DereferencingMetadata = new DereferencingMetadata { ContentType = contentType },
        ContentStream = content,
        ContentMetadata = metadata?.ToPropertyDictionary()
    };

    /// Service endpoint selection: returns the constructed URL for the caller to follow.
    /// ContentType is "text/uri-list" per convention.
    public static DidUrlDereferencingResult ServiceEndpointRedirect(string serviceUrl) => new()
    {
        DereferencingMetadata = new DereferencingMetadata { ContentType = "text/uri-list" },
        ContentStream = serviceUrl
    };
}

public sealed record DereferencingMetadata
{
    /// The Media Type of the returned content (e.g., "application/did+ld+json").
    /// MUST be expressed as an ASCII string per W3C DID Core §7.2.
    public string? ContentType { get; init; }

    /// Error code if dereferencing failed. Standard values:
    /// "invalidDidUrl", "notFound", "contentTypeNotSupported".
    public string? Error { get; init; }
}

public sealed record DidUrlDereferencingOptions
{
    /// The Media Type the caller prefers for the dereferenced content.
    public string? Accept { get; init; }
}
```

**Default implementation**: `DefaultDidUrlDereferencer` composes with `IDidResolver` and implements
the W3C §7.2 dereferencing algorithm for fragment and service endpoint selection (with path and
`relativeRef`). Fragment and `?service=` lookups compare ids after the same normalization (`x`,
`#x` and `<did>#x` are one id), so an id that belongs to another DID never matches by fragment
alone (issue #145). A DID URL with a path and a fragment selects the resource
`<did>/path#fragment`, never `#fragment` alone, and the `service` parameter selects by fragment
(`?service=agent/v1` selects `#agent/v1`); it is never resolved as a path. It also covers
conventional `#files` and `#whois` path dispatch. A conventional path result is a
`text/uri-list` redirect for the caller to retrieve.
Core does not fetch or validate the external resource bytes. `/whois` selects `#whois` and uses its
endpoint directly; every other bare path selects `#files` and appends beneath its endpoint. A
missing conventional service remains `notFound`, and a non-HTTP(S), non-URI, or structured endpoint
on this web-resource path returns `invalidDid`. This conventional dispatch is gated to
`did:webvh`; other methods retain DID Core's generic bare-path behavior. The DID URL path itself is
forced to remain a relative reference, `relativeRef` query injection is ignored, the final URL must
retain the selected endpoint's authority and resolution base, and URI-list output is canonicalized
to prevent a path from introducing a second redirect URI. URI-set endpoints produce one safe URL
per URI entry. Only the exact path `/whois` selects `#whois` (queries do not change the path);
`/whois/` is an ordinary `#files` path.

The dereferencer checks decoded names before calling the resolver. Each recognized query
parameter is single-valued. Repeating `versionId`, `versionTime`, `versionNumber`, `service`,
`serviceType`, or `relativeRef` returns `invalidOptions`, including a repeat with a
percent-encoded name. Unknown parameters are ignored, including repeats. Use at most one
version selector. A version selector can accompany a service or reference parameter.
`versionNumber` is forwarded only when the resolver advertises support for the base DID.
The W3C candidate draft describes duplicate scalar parameters as ambiguous and leaves
their handling to implementations. NetDid deliberately reports `invalidOptions`.
[W3C DID Resolution §3.2.2](https://www.w3.org/TR/2026/CRD-did-resolution-1.0-20261130/#duplicate-parameter-handling)

```csharp
var dereferencer = new DefaultDidUrlDereferencer(resolver);
var options = new DidUrlDereferencingOptions { Accept = "text/uri-list" };

var selectedService = await dereferencer.DereferenceAsync(
    $"{did}?versionNumber=2&service=files", options);
var duplicateService = await dereferencer.DereferenceAsync(
    $"{did}?service=files&%73ervice=agent", options);
// duplicateService.DereferencingMetadata.Error is "invalidOptions".
```

For the first request, the base DID must support ordinal resolution and have a `#files`
service at version 2.

The relationship-list lookup formerly held privately inside the dereferencer is now exposed as a public extension method on `DidDocument`:

```csharp
public static class DidDocumentExtensions
{
    public static IReadOnlyList<VerificationRelationshipEntry>? GetRelationshipEntries(
        this DidDocument document, VerificationRelationship relationship);

    public static IReadOnlyList<VerificationRelationshipEntry>? GetRelationshipEntries(
        this DidDocument document, string relationshipWireName);
}
```

This selector is the shared building block consumed by `DefaultDidUrlDereferencer` (for relationship-constrained fragment dereferencing) and by `DefaultVerificationRelationshipResolver` (see §10.5).

### 10.5 Verification Relationship Resolver

W3C DID Core §5.3 separates verification methods by *purpose* (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityDelegation`). Real-world DID methods can list a referenced verification method whose base DID **differs** from the controller's DID (cross-DID reference), and can expose multiple keys under the same DID with each authorized for a different purpose (e.g. a "hot" key under `capabilityInvocation` and a "cold" key under `capabilityDelegation`). A correct verifier — for example a ZCAP-LD invocation/delegation checker — must therefore ask:

> Does the **controller's** DID document authorize *this specific* verification method for *this specific* relationship?

A string heuristic comparing `bareDid(verificationMethod) == controller` is sound only when the controller's DID and the verification method's base DID coincide (e.g. `did:key`); it admits cross-DID references and ignores per-purpose key separation. `IVerificationRelationshipResolver` exposes the correct check as a single primitive:

```csharp
public enum VerificationRelationship
{
    Authentication,
    AssertionMethod,
    KeyAgreement,
    CapabilityInvocation,
    CapabilityDelegation
}

public enum AuthorizationDecision
{
    Authorized,
    NotAuthorized,
    ControllerNotResolvable
}

public sealed record VerificationRelationshipAuthorizationResult
{
    public required AuthorizationDecision Decision { get; init; }
    public string? ResolutionError { get; init; } // e.g. "notFound", "invalidDid"
    public string? Message { get; init; }
}

public interface IVerificationRelationshipResolver
{
    Task<VerificationRelationshipAuthorizationResult> IsAuthorizedForRelationshipAsync(
        string controllerDid,
        string verificationMethodDidUrl,
        VerificationRelationship relationship,
        CancellationToken ct = default);
}
```

**Tri-state result.** The decision is explicitly tri-state so callers can distinguish "the controller's document *says no*" from "the controller's document could not be resolved at all". The latter case surfaces the underlying resolution error (`notFound`, `invalidDid`, `methodNotSupported`) so a verifier can fail closed *and* log the infrastructure cause rather than silently treating a network blip as denial.

**Default implementation.** `DefaultVerificationRelationshipResolver` is stateless, composes with `IDidResolver`, and uses `DidDocument.GetRelationshipEntries` (see §10.4) to read the relationship list. Verification-method ids inside the list — both `VerificationRelationshipEntry.Reference` strings and embedded `VerificationMethod.Id` values — are compared with the query URL through the shared `DidParser.ComparableId` (§9.3): RFC 3986 resolution against the controller document's `Id` (`"#k1"`, `"keys/1#k1"`, `"/keys/1#k1"`), the bare shorthand `"k1"` ↦ `"#k1"`, and absolute DID URLs of another DID unchanged, matched ordinally (issue #145).

**Worked example — cross-DID reference (controller authorizes a foreign key).**

```jsonc
// did:web:example.com — controller's document
{
  "id": "did:web:example.com",
  "capabilityInvocation": ["did:web:alice.example#key-1"]
}
```

`IsAuthorizedForRelationshipAsync("did:web:example.com", "did:web:alice.example#key-1", CapabilityInvocation)` returns `Authorized`. A naive `bareDid(verificationMethod) == controller` heuristic would reject it because `did:web:alice.example` ≠ `did:web:example.com`.

**Worked example — relationship discrimination (hot/cold key separation).**

```jsonc
// did:web:example.com
{
  "verificationMethod": [
    { "id": "did:web:example.com#hot",  ... },
    { "id": "did:web:example.com#cold", ... }
  ],
  "capabilityInvocation": ["did:web:example.com#hot"],
  "capabilityDelegation": ["did:web:example.com#cold"]
}
```

`IsAuthorizedForRelationshipAsync(..., "did:web:example.com#hot", CapabilityDelegation)` returns `NotAuthorized`. A naive heuristic would authorize the hot key for delegation, defeating the operator's deliberate key separation.

**Scope and limitations.**
- The check resolves *the supplied* `controllerDid`; it does not walk the resolved document's own `controller` list. Callers with a multi-controller capability iterate per controller and OR-combine results.
- Comparison is exact normalized-string match. References that include path or query components (e.g. `did:example:ctrl#k1?versionId=1`) are not stripped — they must match the query VM URL byte-for-byte after normalization.
- No internal caching. If `IDidResolver` is wrapped with `CachingDidResolver`, authorization checks share the cache. The relationship resolver is the single source of truth — do not layer additional caches.

**DI registration.** `services.AddNetDid(...)` registers `IVerificationRelationshipResolver` → `DefaultVerificationRelationshipResolver` as a singleton, alongside `IDidResolver` and `IDidManager`.

---

## 11. Pluggable Key Management

### 11.1 ICapableKeyStore Interface

NetDid generates keys via `IKeyGenerator` but does NOT store them. Persistent key management is the
caller's, through NetCrypto's `ICapableKeyStore`. The interface is designed around one constraint:
**private key material may never be extractable** (HSMs, Azure Key Vault, AWS KMS, hardware
authenticators). NetDid does not define a key-store interface of its own; it consumes the `ISigner` and
`IRecoverableDigestSigner` a store hands out (§11.4).

The interface, its contract and its error taxonomy are NetCrypto's; its README ("Implementing a capable
key store") is the reference. The properties NetDid relies on:

- **Every operation names the key instance.** `GenerateAsync` and `ImportAsync` return a
  `KeyMutationResult` whose `Info` (a `StoredKeyInfo`) carries the `InstanceId` that identifies that key;
  `GetInfoAsync(alias)` and `ListKeysAsync()` are how a caller rediscovers it. Signing, digest signing,
  key agreement, deletion and `CreateSignerAsync(alias, instanceId, algorithm)` all take the instance id.
  After an alias is deleted and re-created, a stale signing, agreement or signer request fails with
  `KeyNotFoundException` instead of using the new key, and a stale delete deletes nothing
  (`KeyDeleteResult.Deleted` is `false`).
- **Public metadata only.** `StoredKeyInfo` carries the alias, instance id, key type and public key,
  never private key material. There is no "get key pair" operation.
- **Mutations are idempotent.** `GenerateAsync`, `ImportAsync` and `DeleteAsync` take a caller-minted
  `KeyOperationId`, so a retried request replays its recorded result instead of acting twice.
- **The algorithm is explicit.** A signer is created for one advertised algorithm
  (`KeyStoreAlgorithms.Ed25519`, `Es256K`, `Es256Der`, ...), which fixes the signature encoding.

> **Key design decision**: The store returns signers, not keys. Returning a `KeyPair` (which contains
> `PrivateKey` bytes) would make HSM integration impossible: the point of an HSM is that private key
> material never leaves the device. `GetInfoAsync` returns only public metadata, and `SignAsync` /
> `CreateSignerAsync` sign without key extraction.

### 11.2 Provided Implementations

| Implementation            | Purpose                                                                 | Production Use? |
| ------------------------- | ----------------------------------------------------------------------- | --------------- |
| `CapableInMemoryKeyStore` | NetCrypto's in-process reference store, for unit tests and development | ❌ Testing only |

NetDid ships no key store of its own.

### 11.3 Expected Third-Party Implementations

The interface is designed to be easily adapted to:

- Azure Key Vault
- AWS KMS
- HashiCorp Vault
- FIDO2/WebAuthn hardware authenticators
- OS-level keystores (Windows CNG, macOS Keychain, Linux Secret Service)
- Custom HSMs

### 11.4 Key Store in DID Operations

All DID method option types that require signing accept an `ISigner` (did:ethr: an
`IRecoverableDigestSigner`) — never a raw `KeyPair`. This is the single integration point between key
management and DID operations:

**Simple path** — caller has a raw key pair (testing, development, software-managed keys):

```csharp
var keyPair = keyGenerator.Generate(KeyType.Ed25519);
var signer = new KeyPairSigner(keyPair, cryptoProvider);

var result = await didWebVhMethod.CreateAsync(new DidWebVhCreateOptions
{
    Domain = "alice.example.com",
    UpdateKey = signer,  // ISigner, not KeyPair
    // ...
});
```

**HSM/Vault path** — private key never leaves the secure enclave:

```csharp
// Key generated inside the HSM (private key never exposed):
var created = await keyStore.GenerateAsync(new KeyGenerateRequest(
    new KeyOperationId(Guid.NewGuid().ToString("N")), "webvh-update-key", KeyType.Ed25519));

// Create an ISigner bound to that key instance; signing happens inside the HSM:
var signer = await keyStore.CreateSignerAsync(
    "webvh-update-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);

var result = await didWebVhMethod.CreateAsync(new DidWebVhCreateOptions
{
    Domain = "alice.example.com",
    UpdateKey = signer,
    // ...
});
```

For did:ethr, generate a `KeyType.Secp256k1` key and create the signer with `KeyStoreAlgorithms.Es256K`.
`CreateSignerAsync` is typed `ISigner`; NetCrypto's `KeyInstanceSigner` also implements
`IRecoverableDigestSigner`, so cast it for `DidEthrUpdateOptions.ControllerKey`:

```csharp
// A secp256k1 key of its own; its InstanceId, not the did:webvh key's, names it below.
var ethrKey = await keyStore.GenerateAsync(new KeyGenerateRequest(
    new KeyOperationId(Guid.NewGuid().ToString("N")), "ethr-controller-key", KeyType.Secp256k1));

var controllerKey = (IRecoverableDigestSigner)await keyStore.CreateSignerAsync(
    "ethr-controller-key", ethrKey.Info.InstanceId, KeyStoreAlgorithms.Es256K);
```

A stale `KeyInstanceSigner` surfaces in did:ethr as `EthereumInteractionException` with the store's
`KeyNotFoundException` as `InnerException`, and nothing is broadcast. Other signer faults are reported as
did:ethr reports any dependency fault: an `ArgumentException`, `OperationCanceledException`,
`TaskCanceledException` or `HttpRequestException` keeps its type, and anything else becomes
`EthereumInteractionException`.

The DID method implementation calls `signer.SignAsync(data)` (did:ethr: `SignDigestAsync`) and
`signer.PublicKey` — it never knows or cares whether the key is in-memory or in a hardware enclave. This
makes HSM, Azure Key Vault, AWS KMS, and FIDO2 integrations first-class citizens rather than afterthoughts.
Because the signer is caller-supplied, each method checks what it returns before publishing: did:ethr
recovers the signature's address and compares it with the sender, and did:webvh verifies each proof under
the key the entry names (`CryptoVerificationException` if it does not verify). did:webvh reads the
signer's `MultibasePublicKey` once per write and refuses one that is not an Ed25519 Multikey before the
signer runs. A cancelled token stops a
did:webvh write before the signer runs, whether or not the signer checks the token, and a token
cancelled while the signer runs makes the write return no log once the signer finishes. The tests in
`KeyStoreSignerTests` (did:webvh and did:ethr), `SignerProofCheckTests` and `WriteCancellationTests` pin
this seam.

---

## 12. W3C DID Test Suite Conformance

### 12.1 Overview

The W3C DID Test Suite (https://github.com/w3c/did-test-suite) is maintained by the W3C DID Working Group and performs interoperability tests across five conformance categories. NetDid MUST pass all applicable tests for every supported DID method (did:key, did:peer, did:webvh, did:ethr).

### 12.2 Conformance Categories

These match the five suites in the W3C DID Implementation Report (https://w3c.github.io/did-test-suite/):

| Suite                     | What It Tests                                                                                                                                                                                                                                                                                                                                                                                                                            | NetDid Applicability |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| **did-identifier**        | DID syntax: method name is ASCII lowercase, method-specific-id conforms to ABNF, overall DID string matches the grammar.                                                                                                                                                                                                                                                                                                                 | All 4 methods        |
| **did-core-properties**   | DID Document properties: `id` is valid DID, `verificationMethod` entries have required fields, `service` entries are well-formed, all verification relationships reference valid VMs. For JSON-LD representations, `@context` must be correct. Also covers consumption (deserialization) — a conforming JSON consumer MUST NOT require `@context`; a JSON-LD consumer MUST verify it. Both MUST handle unknown properties without error. | All 4 methods        |
| **did-production**        | Serialization (production) of DID Documents per content type. For `application/did+ld+json`: MUST include `@context` with correct entries. For `application/did+json`: MUST NOT include `@context`. Both: property names MUST be strings, values MUST conform to the data model type system.                                                                                                                                             | All 4 methods        |
| **did-resolution**        | DID Resolution (§7.1): given a DID, the resolver returns a conformant `DidResolutionResult` with correct `didDocument`, `didResolutionMetadata`, and `didDocumentMetadata`. Covers error cases (`notFound`, `invalidDid`, `methodNotSupported`, `deactivated`).                                                                                                                                                                          | All 4 methods        |
| **did-url-dereferencing** | DID URL Dereferencing (§7.2): given a DID URL (DID + optional path, query, and/or fragment), the dereferencer returns the specific resource identified by the URL. Fragment dereferencing returns elements within the DID Document (verification methods, services). Query-based dereferencing supports service endpoint selection. Covers error handling and content type negotiation.                                                  | All 4 methods        |

### 12.3 Test Fixture Generation

The W3C test suite expects implementations to provide JSON fixture files that describe the implementation and its test vectors. For each DID method, NetDid generates these fixtures automatically via a CLI tool:

```
netdid-test-fixtures generate --method key --output ./fixtures/did-key.json
netdid-test-fixtures generate --method peer --output ./fixtures/did-peer.json
netdid-test-fixtures generate --method webvh --output ./fixtures/did-webvh.json
netdid-test-fixtures generate --method ethr --output ./fixtures/did-ethr.json
```

Each fixture file contains:

```json
{
  "name": "NetDid did:key",
  "implementation": "NetDid",
  "implementer": "Moises Jaramillo",
  "supportedContentTypes": ["application/did+ld+json", "application/did+json"],
  "dids": [
    {
      "did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
      "didDocument": {
        /* full DID Document */
      }
    }
  ],
  "didParameters": {
    "versionId": "...",
    "versionTime": "..."
  }
}
```

### 12.4 Test Harness Integration

The W3C test suite is a Node.js/Jest project. NetDid integrates with it in two ways:

**Approach 1: Fixture-based (primary)**

A .NET CLI tool (`NetDid.TestSuite.W3C.Cli`) generates the fixture JSON files that the W3C test suite consumes. This CLI is invoked in CI before running the Node.js test suite:

```yaml
# CI pipeline
- name: Generate W3C test fixtures
  run: dotnet run --project src/NetDid.TestSuite.W3C.Cli -- generate-all --output ./w3c-fixtures/

- name: Run W3C DID Test Suite
  run: |
    cd w3c-did-test-suite
    npm install
    npm test -- --implementations ../w3c-fixtures/
```

**Approach 2: Resolution & dereferencing endpoints (supplementary)**

For the `did-resolution` and `did-url-dereferencing` suites, NetDid can optionally run a lightweight HTTP server that the W3C test suite queries:

```csharp
// NetDid.TestSuite.W3C.Server — minimal Kestrel app with content negotiation
app.MapGet("/resolve/{did}", async (string did, HttpContext ctx, IDidResolver resolver) =>
{
    // Content negotiation: Accept header determines representation
    var accept = ctx.Request.Headers.Accept.FirstOrDefault() ?? DidContentTypes.JsonLd;
    var options = new DidResolutionOptions { Accept = accept };
    var result = await resolver.ResolveAsync(did, options);

    ctx.Response.ContentType = result.ResolutionMetadata.ContentType ?? accept;
    return Results.Json(new
    {
        didDocument = result.DidDocument,
        didResolutionMetadata = result.ResolutionMetadata,
        didDocumentMetadata = result.DocumentMetadata
    });
});

app.MapGet("/dereference/{*didUrl}", async (string didUrl, HttpContext ctx, IDidUrlDereferencer dereferencer) =>
{
    var accept = ctx.Request.Headers.Accept.FirstOrDefault() ?? DidContentTypes.JsonLd;
    var options = new DidUrlDereferencingOptions { Accept = accept };
    var result = await dereferencer.DereferenceAsync(didUrl, options);

    ctx.Response.ContentType = result.DereferencingMetadata.ContentType ?? accept;
    return Results.Json(new
    {
        dereferencingMetadata = result.DereferencingMetadata,
        contentStream = result.ContentStream,
        contentMetadata = result.ContentMetadata
    });
});
```

### 12.5 Internal Conformance Test Mirror

In addition to running the external W3C suite, NetDid includes its own xUnit test project (`NetDid.Tests.W3CConformance`) that mirrors every normative statement from the DID Core spec as an explicit test case. This provides fast feedback during development without needing the Node.js toolchain:

```csharp
[Trait("Category", "W3CConformance")]
[Trait("Suite", "did-identifier")]
public class DidIdentifierConformanceTests
{
    [Theory]
    [InlineData("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")]
    [InlineData("did:peer:0z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH")]
    public void DID_method_name_must_be_ascii_lowercase(string did)
    {
        var method = DidParser.ExtractMethod(did);
        Assert.NotNull(method);
        Assert.All(method, c => Assert.True(char.IsAsciiLetterLower(c)));
    }

    [Theory]
    [InlineData("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")]
    public void DID_must_match_did_syntax(string did)
    {
        Assert.True(DidParser.IsValid(did));
    }

    // ... one test per normative statement
}

[Trait("Category", "W3CConformance")]
[Trait("Suite", "did-core-properties")]
public class DidCorePropertiesConformanceTests
{
    [Fact]
    public void DID_document_id_must_be_valid_did()
    {
        // For each method, create a DID, resolve it, verify doc.Id is valid
    }

    [Fact]
    public void Verification_method_id_must_be_valid_did_url()
    {
        // Verify every VM.Id in every resolved doc is a valid DID URL
    }

    [Fact]
    public void JsonLd_context_must_include_did_v1_as_first_entry()
    {
        // When produced as application/did+ld+json:
        // Verify @context[0] == "https://www.w3.org/ns/did/v1"
    }

    [Fact]
    public void Json_consumer_must_not_require_context()
    {
        // A valid application/did+json document without @context must deserialize successfully
        var json = """{"id": "did:key:z6Mkf...", "verificationMethod": [...]}""";
        var doc = DidDocumentSerializer.Deserialize(json, DidContentTypes.Json);
        Assert.NotNull(doc);
        Assert.Null(doc.Context);
    }

    [Fact]
    public void Service_id_must_be_valid_did_url()
    {
        // For methods that support services, verify service IDs
    }

    // ... comprehensive coverage of every DID Core §4-§5 normative statement
}

[Trait("Category", "W3CConformance")]
[Trait("Suite", "did-production")]
public class DidProductionConformanceTests
{
    // --- application/did+ld+json (JSON-LD) production ---

    [Fact]
    public void JsonLd_representation_must_include_context()
    {
        // Serialize as did+ld+json, verify "@context" is present and starts with DID v1 URI
        var json = DidDocumentSerializer.Serialize(doc, DidContentTypes.JsonLd);
        var root = JsonDocument.Parse(json).RootElement;
        Assert.True(root.TryGetProperty("@context", out var ctx));
        Assert.Equal("https://www.w3.org/ns/did/v1", ctx[0].GetString());
    }

    [Fact]
    public void JsonLd_context_must_include_additional_contexts_for_vm_types()
    {
        // If document contains Multikey VMs, @context must include multikey context
    }

    // --- application/did+json (plain JSON) production ---

    [Fact]
    public void Json_representation_must_not_include_context()
    {
        // Serialize as did+json, verify "@context" is NOT present
        var json = DidDocumentSerializer.Serialize(doc, DidContentTypes.Json);
        var root = JsonDocument.Parse(json).RootElement;
        Assert.False(root.TryGetProperty("@context", out _));
    }

    // --- Shared production requirements ---

    [Fact]
    public void All_property_names_must_be_strings()
    {
        // Parse the JSON (both representations), verify all keys are string type
    }

    [Fact]
    public void Serialized_document_must_be_valid_json()
    {
        // For each method, create → serialize (both content types) → verify parseable as JSON
    }

    [Fact]
    public void Both_representations_must_preserve_all_did_core_properties()
    {
        // Serialize as did+ld+json and did+json, verify both contain id, verificationMethod, etc.
        // The only difference should be presence/absence of @context
    }
}

[Trait("Category", "W3CConformance")]
[Trait("Suite", "did-resolution")]
public class DidResolutionConformanceTests
{
    [Fact]
    public async Task Resolution_must_return_did_resolution_metadata()
    {
        // Resolve a valid DID → result.ResolutionMetadata is not null
    }

    [Fact]
    public async Task Resolution_of_invalid_did_must_return_invalidDid_error()
    {
        var result = await _resolver.ResolveAsync("not-a-did");
        Assert.Equal("invalidDid", result.ResolutionMetadata.Error);
    }

    [Fact]
    public async Task Resolution_of_unknown_method_must_return_methodNotSupported()
    {
        var result = await _resolver.ResolveAsync("did:unknown:abc");
        Assert.Equal("methodNotSupported", result.ResolutionMetadata.Error);
    }

    [Fact]
    public async Task Resolution_of_deactivated_did_must_indicate_deactivation()
    {
        // Create a DID, deactivate it, resolve it, verify metadata.Deactivated == true
    }
}

[Trait("Category", "W3CConformance")]
[Trait("Suite", "did-url-dereferencing")]
public class DidUrlDereferencingConformanceTests
{
    [Fact]
    public async Task Fragment_must_dereference_to_verification_method()
    {
        // did:key:z6Mkf...#z6Mkf... → returns the VerificationMethod resource
    }

    [Fact]
    public async Task Fragment_must_dereference_to_service()
    {
        // did:webvh:...#pds-1 → returns the Service resource
    }

    [Fact]
    public async Task Dereferencing_must_use_complete_did_url_including_fragment()
    {
        // W3C §7.2: "To dereference a DID fragment, the complete DID URL
        // including the DID fragment MUST be used."
    }

    [Fact]
    public async Task Dereferencing_invalid_fragment_must_return_error()
    {
        // did:key:z6Mkf...#nonexistent → error in dereferencingMetadata
    }

    [Fact]
    public async Task Dereferencing_must_return_content_type_as_ascii_string()
    {
        // The Media Type MUST be expressed as an ASCII string
    }

    [Fact]
    public async Task Service_query_must_dereference_to_service_endpoint()
    {
        // did:webvh:...?service=pds-1 → returns the service endpoint URL
        // The service query matches by the fragment portion of the service id
        // (e.g., "#pds-1"), NOT by service type (e.g., "TurtleShellPds").
    }

    // ... one test per normative statement from §7.2
}
```

### 12.6 CI Pipeline for Conformance

```yaml
name: W3C Conformance

on: [push, pull_request]

jobs:
  internal-conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: "10.0.x"
      - run: dotnet test --filter "Category=W3CConformance" --logger "trx"

  w3c-test-suite:
    runs-on: ubuntu-latest
    needs: internal-conformance
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: "10.0.x"
      - uses: actions/setup-node@v4
        with:
          node-version: "20"

      # Generate fixtures from NetDid
      - name: Build and generate fixtures
        run: |
          dotnet build src/NetDid.TestSuite.W3C.Cli/
          dotnet run --project src/NetDid.TestSuite.W3C.Cli -- generate-all \
            --output ./w3c-fixtures/

      # Clone and run the W3C test suite
      - name: Clone W3C DID Test Suite
        run: git clone https://github.com/w3c/did-test-suite.git

      # Install NetDid fixtures into the test suite
      - name: Install fixtures
        run: |
          cp ./w3c-fixtures/*.json did-test-suite/packages/did-core-test-server/suites/implementations/

      - name: Run W3C tests
        run: |
          cd did-test-suite
          npm install
          npm test

      - name: Upload test results
        uses: actions/upload-artifact@v4
        with:
          name: w3c-conformance-report
          path: did-test-suite/packages/did-core-test-server/reports/
```

### 12.7 Conformance Badges

Once all tests pass, the project README displays conformance badges:

```markdown
![W3C DID Identifier](https://img.shields.io/badge/W3C-did--identifier-green)
![W3C DID Core Properties](https://img.shields.io/badge/W3C-did--core--properties-green)
![W3C DID Production](https://img.shields.io/badge/W3C-did--production-green)
![W3C DID Resolution](https://img.shields.io/badge/W3C-did--resolution-green)
![W3C DID URL Dereferencing](https://img.shields.io/badge/W3C-did--url--dereferencing-green)
```

---

## 13. Integration with zcap-dotnet

### 13.1 Bridge Interface

The primary integration point between NetDid and zcap-dotnet is DID URL Dereferencing — the W3C §7.2 standard mechanism for resolving a DID URL to the specific resource it identifies. ZCAP-LD invocation proofs reference a `verificationMethod` by DID URL (e.g., `did:key:z6Mkf...#z6Mkf...`), so zcap-dotnet needs to dereference that URL to obtain the actual public key material.

**Primary interface**: `IDidUrlDereferencer` (defined in §10.4) is the standard W3C-compliant interface that zcap-dotnet consumes directly:

```csharp
// zcap-dotnet verifying a ZCAP invocation — standard path via IDidUrlDereferencer:
var didUrl = invocation.Proof.VerificationMethod; // "did:key:z6Mkf...#z6Mkf..."

var result = await dereferencer.DereferenceAsync(didUrl);
if (result.DereferencingMetadata.Error is not null)
    throw new VerificationException($"Cannot dereference {didUrl}: {result.DereferencingMetadata.Error}");

// DereferenceAsync returns a VerificationMethod — the W3C data model with
// PublicKeyMultibase / PublicKeyJwk. To get verification-ready KeyType + raw bytes,
// use the convenience wrapper (IVerificationMethodResolver) shown below.
var vm = result.ContentStream as VerificationMethod
    ?? throw new VerificationException($"Expected VerificationMethod, got {result.ContentStream?.GetType().Name}");
```

**Convenience wrapper**. `IVerificationMethodResolver.ResolveKeyAsync` delegates DID URL
dereferencing to `IDidUrlDereferencer` and returns the key type and raw public key bytes.
It returns `null` for a result without extractable key material, including
address-only `blockchainAccountId` entries. See §8.5 for how did:ethr resolution can supply
full public keys from on-chain events.

The default resolver prefers `publicKeyMultibase`. It decodes the Multikey with NetCid and
uses NetCrypto to check the expected length and validate the SEC1 or BLS12-381 point.
SEC1 Multikeys use the compressed representation. A BLS12-381 G1 or G2 public key must use
the canonical compressed encoding of a non-identity point in the prime-order subgroup.
With `publicKeyJwk`, the resolver calls NetCrypto for extraction and then checks the returned
key length. NetCrypto already checks EC and BLS12-381 points during JWK extraction.
Validation of Ed25519 and X25519 in both representations is limited to length.

Malformed Multibase or Multicodec encoding propagates NetCid's `CidFormatException`, a
`FormatException`. An unsupported key type, malformed JWK, incorrect key length, or invalid
BLS12-381 key raises `ArgumentException`. An invalid elliptic-curve point raises
`CryptographicException` for EC JWKs and for SEC1 Multikeys of the expected length.
A BLS native initialization failure propagates as `TypeInitializationException`.

### 13.2 Usage in zcap-dotnet

```csharp
// Option A — direct use of IDidUrlDereferencer (W3C-standard):
// Returns the VerificationMethod data model (PublicKeyMultibase, PublicKeyJwk, etc.).
// The caller must extract key material manually — prefer Option B for verification.
var result = await dereferencer.DereferenceAsync(invocation.Proof.VerificationMethod);
var vm = result.ContentStream as VerificationMethod;

// Option B — convenience wrapper (preferred for verification):
// Returns the key type and public key bytes.
var resolved = await verificationMethodResolver.ResolveKeyAsync(
    invocation.Proof.VerificationMethod)
    ?? throw new VerificationException("No public key found for the verification method.");

bool signatureValid = cryptoProvider.Verify(
    resolved.KeyType,
    resolved.PublicKey,
    invocation.SignedPayload,
    invocation.Proof.SignatureBytes);
```

### 13.3 Signing with DID Keys

For creating ZCAP invocations, zcap-dotnet needs to sign with a DID's key via `ISigner`:

```csharp
// The caller provides their DID and an ISigner (from KeyPair or key store):
var did = "did:key:z6Mkf...";
// keyInstanceId: the StoredKeyInfo.InstanceId the store returned when it generated the key.
var signer = await keyStore.CreateSignerAsync(
    "my-signing-key", keyInstanceId, KeyStoreAlgorithms.Ed25519);
var signature = await signer.SignAsync(payload);

// The ZCAP invocation proof references:
// "verificationMethod": "did:key:z6Mkf...#z6Mkf..."
// "proofValue": "<base64url-signature>"
```

### 13.4 Dual-Identity Pattern in ZCAP Context

When using the dual-identity pattern (see Appendix A), zcap-dotnet signs ZCAPs with the did:key identity. The discoverable identity (did:webvh or did:ethr) must be known to the verifier through an out-of-band channel — typically the ZCAP delegation chain or a prior relationship (see §A.4). Once both DIDs are known, `IDualIdentityManager.VerifyLinkAsync` confirms key equivalence and `alsoKnownAs`, and `GetVerifiedServicesAsync` extracts the TurtleShell PDS endpoint. The ZCAP itself is valid because the key is the same — the DID is just a different pointer to it.

---

## 14. Monorepo Structure

```
netdid/
├── Directory.Build.props              # Shared build config, TFM = net10.0
├── Directory.Packages.props           # Central package management
├── netdid.sln
├── .editorconfig
├── LICENSE                            # Apache 2.0
├── README.md
├── .github/
│   └── workflows/
│       ├── ci.yml                     # Build + test + W3C internal conformance
│       ├── w3c-conformance.yml        # Full W3C DID Test Suite run
│       └── release.yml                # NuGet publish
│
├── src/
│   ├── NetDid.Core/                   # Core abstractions, DID document model, key gen, crypto
│   │   ├── NetDid.Core.csproj
│   │   ├── IDidMethod.cs
│   │   ├── IDidResolver.cs
│   │   ├── IDidManager.cs             # Unified DID lifecycle manager (Veramo-inspired)
│   │   ├── DidManager.cs              # Default IDidManager routing across methods
│   │   ├── DidMethodBase.cs
│   │   ├── Exceptions/
│   │   │   ├── NetDidException.cs
│   │   │   ├── InvalidDidException.cs
│   │   │   ├── MethodNotSupportedException.cs
│   │   │   ├── OperationNotSupportedException.cs
│   │   │   ├── DidResolutionException.cs
│   │   │   ├── CryptoVerificationException.cs
│   │   │   ├── LogChainValidationException.cs
│   │   │   └── EthereumInteractionException.cs
│   │   ├── DidContentTypes.cs
│   │   ├── Model/
│   │   │   ├── Did.cs
│   │   │   ├── DidDocument.cs
│   │   │   ├── DidDocumentBuilder.cs   # Fluent API for building DID Documents
│   │   │   ├── VerificationMethod.cs
│   │   │   ├── Service.cs
│   │   │   ├── VerificationRelationshipEntry.cs
│   │   │   ├── DidResolutionResult.cs
│   │   │   ├── DidResolutionMetadata.cs
│   │   │   ├── DidResolutionOptions.cs
│   │   │   ├── DidDocumentMetadata.cs
│   │   │   ├── DidCreateResult.cs
│   │   │   ├── DidUpdateResult.cs
│   │   │   ├── DidDeactivateResult.cs
│   │   │   ├── DidUrl.cs
│   │   │   ├── DidUrlDereferencingResult.cs
│   │   │   ├── DereferencingMetadata.cs
│   │   │   └── DidUrlDereferencingOptions.cs
│   │   │                                   # crypto providers, signers, key types, keystore,
│   │   │                                   # JWK, KDF, BBS + native FFI → NetCrypto package
│   │   │                                   # JCS canonicalization → NetCid package
│   │   ├── Parsing/
│   │   │   └── DidParser.cs
│   │   ├── Serialization/
│   │   │   └── DidDocumentSerializer.cs
│   │   ├── Resolution/
│   │   │   ├── CompositeDidResolver.cs
│   │   │   ├── CachingDidResolver.cs
│   │   │   ├── IDidUrlDereferencer.cs
│   │   │   ├── DefaultDidUrlDereferencer.cs
│   │   │   ├── IVerificationMethodResolver.cs
│   │   │   └── DefaultVerificationMethodResolver.cs
│   │   └── (no Crypto/KeyStore/Jwk — provided by the NetCrypto package)
│   │
│   ├── NetDid.Method.Key/            # did:key implementation
│   │   ├── NetDid.Method.Key.csproj
│   │   ├── DidKeyMethod.cs
│   │   └── DidKeyCreateOptions.cs
│   │
│   ├── NetDid.Method.Peer/           # did:peer implementation
│   │   ├── NetDid.Method.Peer.csproj
│   │   ├── DidPeerMethod.cs
│   │   ├── DidPeerCreateOptions.cs
│   │   ├── Numalgo0Handler.cs
│   │   ├── Numalgo2Handler.cs
│   │   ├── Numalgo2ServiceEncoder.cs
│   │   └── Numalgo4Handler.cs
│   │
│   ├── NetDid.Method.WebVH/          # did:webvh implementation
│   │   ├── NetDid.Method.WebVH.csproj
│   │   ├── DidWebVhMethod.cs
│   │   ├── DidWebVhCreateOptions.cs
│   │   ├── DidWebVhUpdateOptions.cs
│   │   ├── DidWebVhResolveOptions.cs
│   │   ├── LogEntry.cs
│   │   ├── LogEntryParser.cs
│   │   ├── LogChainValidator.cs
│   │   ├── ScidGenerator.cs                 # SCID/entryHash via NetCid.JcsCanonicalizer
│   │   ├── WebVhProofVerifier.cs            # eddsa-jcs-2022 verify (DataProofsDotnet) + did:key anti-spoof
│   │   ├── PreRotationManager.cs
│   │   ├── WitnessValidator.cs
│   │   └── IWebVhHttpClient.cs
│   │
│   ├── NetDid.Method.Ethr/           # did:ethr implementation
│   │   ├── NetDid.Method.Ethr.csproj
│   │   ├── DidEthrMethod.cs
│   │   ├── DidEthrCreateOptions.cs
│   │   ├── DidEthrResolveOptions.cs
│   │   ├── DidEthrUpdateOptions.cs
│   │   ├── DidEthrDeactivateOptions.cs
│   │   ├── Abi/                      # AbiEncoder, AbiDecoder
│   │   ├── Crypto/                   # EthereumAddress, EthrIdentifier
│   │   ├── Deployment/               # Erc1056Registry (vendored bytecode + DeployAsync)
│   │   ├── Erc1056/                  # Erc1056Calls/Events/Topics, EventParser, TransactionBuilder
│   │   ├── Resolution/               # EthrDocumentBuilder
│   │   ├── Rpc/                      # IEthereumRpcClient(+Factory), Default*, KnownNetworks,
│   │   │                             #   EthereumNetworkConfig, LogEntry/Filter, TransactionReceipt
│   │   └── Transactions/             # RlpEncoder, EthereumTransaction, TransactionPipeline
│   │
│   ├── NetDid.Extensions.DependencyInjection/  # Optional Microsoft.Extensions.DI integration
│   │   ├── NetDid.Extensions.DependencyInjection.csproj
│   │   ├── NetDidServiceCollectionExtensions.cs
│   │   └── NetDidBuilder.cs
│   │
│   └── NetDid.TestSuite.W3C.Cli/     # CLI tool that generates W3C test fixtures
│       ├── NetDid.TestSuite.W3C.Cli.csproj
│       ├── Program.cs
│       ├── FixtureGenerator.cs
│       └── Commands/
│           ├── GenerateAllCommand.cs
│           └── GenerateMethodCommand.cs
│
├── tests/
│   ├── NetDid.Core.Tests/
│   │   ├── Parsing/
│   │   │   └── DidParserTests.cs
│   │   ├── Encoding/
│   │   │   ├── MulticodecEncoderTests.cs
│   │   │   ├── MultibaseEncoderTests.cs
│   │   │   └── Base58BtcTests.cs
│   │   ├── Crypto/
│   │   │   ├── DefaultKeyGeneratorTests.cs
│   │   │   ├── DefaultCryptoProviderTests.cs
│   │   │   ├── DefaultBbsCryptoProviderTests.cs
│   │   │   └── JsonCanonicalizationTests.cs
│   │   ├── DidManagerTests.cs
│   │   ├── Model/
│   │   │   ├── DidDocumentTests.cs
│   │   │   └── DidDocumentBuilderTests.cs
│   │   ├── Serialization/
│   │   │   └── DidDocumentSerializerTests.cs
│   │   └── Resolution/
│   │       ├── CompositeDidResolverTests.cs
│   │       └── CachingDidResolverTests.cs
│   │
│   ├── NetDid.Method.Key.Tests/
│   │   ├── DidKeyMethodTests.cs
│   │   ├── Ed25519KeyTests.cs
│   │   ├── P256KeyTests.cs
│   │   ├── P384KeyTests.cs
│   │   ├── Secp256k1KeyTests.cs
│   │   ├── X25519KeyTests.cs
│   │   ├── Bls12381G2KeyTests.cs
│   │   └── CrossMethodVectorTests.cs    # Known test vectors from did:key spec
│   │
│   ├── NetDid.Method.Peer.Tests/
│   │   ├── Numalgo0Tests.cs
│   │   ├── Numalgo2Tests.cs
│   │   ├── Numalgo2ServiceEncoderTests.cs
│   │   ├── Numalgo4Tests.cs
│   │   └── PeerInteropVectorTests.cs    # Test vectors from DIF spec
│   │
│   ├── NetDid.Method.WebVH.Tests/
│   │   ├── DidWebVhMethodTests.cs
│   │   ├── LogChainValidatorTests.cs
│   │   ├── ScidGeneratorTests.cs
│   │   ├── PreRotationManagerTests.cs
│   │   ├── WitnessValidatorTests.cs
│   │   └── IntegrationTests/
│   │       └── DidWebVhRoundTripTests.cs
│   │
│   ├── NetDid.Method.Ethr.Tests/
│   │   ├── DidEthrMethodTests.cs
│   │   ├── DidEthrResolveCorrectnessTests.cs
│   │   ├── DidEthrResolverHardeningTests.cs
│   │   ├── AbiDecoderTests.cs
│   │   ├── Erc1056EventParserTests.cs
│   │   ├── EthereumAddressTests.cs
│   │   ├── EthereumIdentifierTests.cs
│   │   ├── EthrDocumentBuilderTests.cs
│   │   ├── DefaultEthereumRpcClientTests.cs
│   │   └── KnownNetworksTests.cs
│   │       └── SepoliaIntegrationTests.cs       # Against Sepolia testnet
│   │
│   ├── NetDid.Tests.W3CConformance/             # Internal mirror of W3C test suite
│   │   ├── DidIdentifierConformanceTests.cs
│   │   ├── DidCorePropertiesConformanceTests.cs
│   │   ├── DidProductionConformanceTests.cs
│   │   ├── DidConsumptionConformanceTests.cs
│   │   └── DidResolutionConformanceTests.cs
│   │
│   ├── NetDid.Extensions.DependencyInjection.Tests/  # DI registration tests
│   │   └── ServiceRegistrationTests.cs
│   │
│   └── NetDid.Integration.Tests/
│       ├── DualIdentityPatternTests.cs
│       ├── ZcapDotnetBridgeTests.cs
│       └── AllMethodsRoundTripTests.cs
│                                       # (no native/ crate — the BBS Rust FFI lives in the
│                                       #  crypto-dotnet repo and ships inside the NetCrypto NuGet)
│
└── docs/
    ├── getting-started.md
    ├── did-key-guide.md
    ├── did-peer-guide.md
    ├── did-webvh-guide.md
    ├── did-ethr-guide.md
    ├── dual-identity-pattern.md
    ├── key-management-guide.md
    └── w3c-conformance.md
```

---

## 15. Testing Strategy

### 15.1 Test Pyramid

```
              ┌──────────────────┐
              │  W3C Conformance │  ← External test suite (Node.js)
              │  (authoritative) │
             ┌┴──────────────────┴┐
             │  Integration Tests  │  ← Real networks (Sepolia, HTTP)
             │                     │
            ┌┴─────────────────────┴┐
            │  W3C Conformance       │  ← Internal xUnit mirror
            │  (internal, fast)      │
           ┌┴───────────────────────┴┐
           │   Unit Tests             │  ← Every class, every edge case
           │   (many, fast)           │
           └──────────────────────────┘
```

### 15.2 Test Infrastructure

| Tool                 | Usage                                                                      |
| -------------------- | -------------------------------------------------------------------------- |
| **xUnit v3**         | Test framework (`xunit.v3.mtp-off`: runs under VSTest)                     |
| **AwesomeAssertions** | Readable assertions (Apache-2.0 fork of FluentAssertions)                 |
| **NSubstitute**      | Mocking `IEthereumRpcClient`, `IWebVhHttpClient`                           |
| **Verify**           | Snapshot testing for DID Document serialization (catch unintended changes) |
| **Bogus**            | Generate random test data                                                  |
| **WireMock.Net**     | Mock HTTP servers for webvh endpoints                                      |
| **Testcontainers**   | Ganache/Hardhat container for did:ethr integration tests                   |

### 15.3 Test Categories

```csharp
[Trait("Category", "Unit")]              // No I/O, no Docker, no network
[Trait("Category", "Integration")]       // Requires Docker or network
[Trait("Category", "W3CConformance")]    // Internal W3C conformance tests
[Trait("Category", "W3CExternal")]       // Marks tests driven by external W3C suite
[Trait("Category", "Network")]           // Requires real network (Sepolia testnet)
```

### 15.4 Key Test Scenarios

**Encoding/Decoding Tests:**

- Multicodec round-trip for all 7 key types (Ed25519, X25519, P-256, P-384, secp256k1, BLS12-381 G1, BLS12-381 G2)
- Multibase round-trip for base58btc, base64url, base32lower
- Known test vectors from each DID method specification

**did:key Tests:**

- Create with each key type (Ed25519, X25519, P-256, P-384, secp256k1, BLS12-381 G2) → DID string is correct
- Resolve → DID Document has correct structure
- Ed25519 → derives X25519 key agreement correctly
- BLS12-381 G2 → verification relationships are assertionMethod + capabilityInvocation (NOT authentication)
- BBS+ round-trip: create did:key with BLS12-381 G2, sign messages, derive selective disclosure proof, verify proof
- Known test vectors from W3C CCG spec
- Invalid multibase string → resolution error

**did:peer Tests:**

- Numalgo 0 equivalence with did:key
- Numalgo 2 round-trip: create with keys + services → resolve → keys and services match
- Numalgo 2 service abbreviation encoding
- Numalgo 4 short-form hash matches long-form content
- Numalgo 4 short-form resolution without long-form → notFound
- Test vectors from DIF spec

**did:webvh Tests:**

- Genesis log entry creation and SCID derivation
- Log chain validation: valid chain passes, tampered entry fails
- Pre-rotation: valid rotation succeeds, unauthorized key rejected
- Witness validation: threshold met passes, unmet fails
- did:web backwards compatibility: DID conversion is correct
- Update: new entry chains correctly, proof is valid
- Deactivation: resolved document shows deactivated
- Version resolution: specific version and version-at-time

**did:ethr Tests:**

- Address derivation from secp256k1 public key matches known Ethereum addresses
- Default DID Document for a new address (no on-chain history)
- Event replay: simulated DIDOwnerChanged, DIDDelegateChanged, DIDAttributeChanged events → correct DID Document
- Service endpoint attribute encoding: `did/svc/TurtleShellPds` → parsed correctly
- Delegate expiration: expired delegates excluded from document
- Deactivation via owner change to null address
- Multi-network: same address on mainnet vs. sepolia produces distinct DIDs
- Historical resolution: `versionId` (block number) and `versionTime` select the correct event prefix; non-canonical selectors return `invalidOptions` before any RPC call
- Hostile-RPC hardening: incomplete, foreign-registry, foreign-identity, duplicate-`logIndex`, `removed: true`, forward-pointing, and decreasing-timestamp histories all fail closed to `internalError` (issue #116: infrastructure/consistency failures are never `notFound`; a fixed, library-owned `message` in the resolution metadata distinguishes a pruned/incomplete history from a generic failure — exception text from injectable seams is never exposed. Legacy string error vocabulary; RFC 9457 error-object migration tracked in #123)
- RLP + EIP-155 transaction construction pinned to published external vectors (the EIP-155 canonical example, Yellow Paper RLP vectors)
- Write path: operation ordering (owner change last), pre-flight owner check broadcasts nothing, mid-batch revert reports landed transactions, write deadline vs caller cancellation
- Meta-transaction generation for BOTH contract generations, including the legacy nonce[identity] quirk for attribute operations — proven against the emulator and against real registry bytecode on Anvil (env-gated Testcontainers suite)

**Cross-Method Tests:**

- Same Ed25519 key produces consistent DID Documents across did:key, did:peer:0, did:webvh
- CompositeDidResolver routes to correct method
- CachingDidResolver caches and expires correctly
- VerificationMethodResolver extracts correct key material from any method

---

## 16. Implementation Phases

### Phase 1: Core Foundation (Week 1-2) — COMPLETE

| Item | Description                                                                                                              | Status |
| ---- | ------------------------------------------------------------------------------------------------------------------------ | ------ |
| 1.1  | Monorepo scaffolding: solution, projects, build props, CI pipeline                                                       | Done   |
| 1.2  | `NetDid.Core`: DID Document model, serialization, DidParser                                                              | Done   |
| 1.3  | Cryptographic primitives: `IKeyGenerator`, `ICryptoProvider` with Ed25519, P-256, P-384, secp256k1, BLS12-381 G1/G2      | Done   |
| 1.3b | BBS+ cryptographic primitives: `IBbsCryptoProvider` with BLS12-381 G2, multi-message sign, derive proof, verify proof    | Done   |
| 1.3c | JCS (JSON Canonicalization Scheme, RFC 8785) implementation for Data Integrity Proofs                                    | Done   |
| 1.4  | Multicodec and Multibase encoding/decoding                                                                               | Done   |
| 1.5  | `IKeyStore` interface + `InMemoryKeyStore`                                                                               | Done   |
| 1.6  | JWK conversion utilities                                                                                                 | Done   |
| 1.7  | `CompositeDidResolver`, `CachingDidResolver`, `DefaultDidUrlDereferencer`                                                | Done   |
| 1.8  | Unit tests for all Core code (219 tests, 0 failures, 0 warnings)                                                        | Done   |

**Deliverable**: Core library compiles with zero warnings. All cryptographic primitives fully implemented and tested including BLS12-381 and BBS+ selective disclosure.

#### Phase 1 Implementation Summary

**Cryptographic primitives** (7 key types, 219 tests):
> All cryptographic primitives below are **provided by the NetCrypto package** (the
> `crypto-dotnet` repository) as of v2.0.0 — NetDid consumes them, it does not implement them.
> The algorithm details are retained here as a reference for the behaviour NetDid relies on.

- Ed25519, X25519, P-256, P-384, secp256k1 — NetCrypto implements these using NSec.Cryptography, System.Security.Cryptography, and NBitcoin.Secp256k1
- BLS12-381 G1/G2 key generation and sign/verify — NetCrypto implements these using `Nethermind.Crypto.Bls` (C# wrapper around Supranational's `blst` C library). G1 public keys are 48 bytes compressed, G2 public keys are 96 bytes compressed, private keys are 32-byte scalars. The G2 variant uses `P2.Generator().Mult(scalar)` for key derivation since P2 lacks `FromSk()`. Pairing-based signature verification uses the `Pairing` class with `Aggregate` + `Commit` + `FinalVerify`
- BBS+ multi-message signatures with selective disclosure — NetCrypto provides these via a Rust FFI shim (the `zkryptium-ffi` crate in the crypto-dotnet repo) wrapping the [zkryptium](https://github.com/Cybersecurity-LINKS/zkryptium) crate (IETF draft-irtf-cfrg-bbs-signatures-10, BLS12-381-SHA-256 ciphersuite). The shim exposes C-ABI functions consumed via `[LibraryImport]` P/Invoke source generation; messages and indices cross the FFI boundary as flat little-endian TLV buffers. Signatures are 80 bytes; proofs are variable-length. The per-RID native binaries reach NetDid transitively through the NetCrypto NuGet package — there is no native build step in this repository.

**Native interop architecture** (owned by NetCrypto / crypto-dotnet):
```
Rust (zkryptium crate, Apache 2.0)
  └── zkryptium-ffi/src/lib.rs           (C-ABI extern functions, in crypto-dotnet)
       └── libzkryptium_ffi.{dylib,so,dll}  (per-platform native binary, shipped in the NetCrypto NuGet)
            └── NetCrypto.Native.ZkryptiumNative  ([LibraryImport] P/Invoke, internal to NetCrypto)
                 └── NetCrypto.DefaultBbsCryptoProvider  (managed IBbsCryptoProvider)
```

**Test coverage**: 219 unit tests across 19 test files covering all public API surface — cryptographic operations (keygen, sign/verify, key agreement, BBS+ selective disclosure), encoding (multibase, multicodec, base58, base64url), serialization (JSON-LD/JSON round-trips, polymorphic DID Document properties), resolution (composite routing, caching, URL dereferencing), key storage (InMemoryKeyStore), JWK conversion, and JSON canonicalization (RFC 8785).

### Phase 2: did:key + did:peer (Week 3-4)

| Item | Description                                                                                   |
| ---- | --------------------------------------------------------------------------------------------- |
| 2.1  | `DidKeyMethod`: create and resolve for Ed25519, X25519, P-256, P-384, secp256k1, BLS12-381 G2 |
| 2.2  | X25519 derivation from Ed25519                                                                |
| 2.3  | W3C CCG did:key test vectors passing                                                          |
| 2.4  | `DidPeerMethod`: numalgo 0, numalgo 2, numalgo 4                                              |
| 2.5  | Numalgo 2 service abbreviation encoder/decoder                                                |
| 2.6  | DIF did:peer test vectors passing                                                             |
| 2.7  | W3C conformance tests (internal) for both methods                                             |
| 2.8  | W3C DID Test Suite fixture generation for did:key and did:peer                                |

**Deliverable**: did:key and did:peer fully working. First W3C conformance run passes.

### Phase 3: did:webvh (Week 5-7) — COMPLETE

| Item | Description                                                     | Status |
| ---- | --------------------------------------------------------------- | ------ |
| 3.1  | Log entry model and JSON Lines parser                           | Done   |
| 3.2  | SCID generation from genesis entry                              | Done   |
| 3.3  | Data Integrity Proof creation (eddsa-jcs-2022) and verification | Done   |
| 3.4  | Hash chain validation across log entries                        | Done   |
| 3.5  | Create: genesis log entry generation                            | Done   |
| 3.6  | Resolve: fetch log, validate chain, return document             | Done   |
| 3.7  | Update: append log entry with chaining                          | Done   |
| 3.8  | Pre-rotation manager                                            | Done   |
| 3.9  | Witness validation                                              | Done   |
| 3.10 | Deactivation                                                    | Done   |
| 3.11 | did:web backwards compatibility conversion                      | Done   |
| 3.12 | `IWebVhHttpClient` with mock for testing                        | Done   |
| 3.13 | W3C conformance tests                                           | Done   |

**Deliverable**: did:webvh full CRUD operational. Log chain validation hardened.

#### Phase 3 Implementation Summary

**did:webvh method** (dedicated tests + W3C conformance coverage):
- Full CRUD lifecycle: Create, Resolve, Update, Deactivate with cryptographically chained JSON Lines log
- SCID (Self-Certifying Identifier) generation via the v1.0 placeholder algorithm: JCS canonicalize → SHA-256 → complete multihash → bare base58btc, followed by a distinct genesis entry-hash pass after SCID substitution
- Data Integrity Proofs (eddsa-jcs-2022) engine in NetDid.Core for reuse by future methods
- Hash chain validation across log entries with entry hash linking
- Pre-rotation manager with key commitment validation (SHA-256 hash commitments via nextKeyHashes)
- Witness validation with validated policies and distinct verified-signer thresholds
- did:web backwards compatibility: automatic did.json generation alongside did.jsonl
- HTTP client abstraction (`IWebVhHttpClient`) with mock for testing
- DID URL mapper: `did:webvh:<SCID>:<domain>` → `https://<domain>/.well-known/did.jsonl`
- Comprehensive samples with 7 usage examples (create, resolve, update, key rotation, deactivate, dual-identity)
- Web server setup documentation (ASP.NET Core, NGINX, Apache, Caddy, cloud hosting)

### Phase 4: did:ethr (Week 8-11)

| Item | Description                                                                      | Status |
| ---- | -------------------------------------------------------------------------------- | ------ |
| 4.1  | secp256k1 key support (generate, sign, recover)                                  | ✅ (NetCrypto) |
| 4.2  | Keccak-256 hash implementation                                                   | ✅ (`NetCrypto.Keccak256`) |
| 4.3  | Ethereum address derivation from secp256k1 public key                            | ✅ |
| 4.4  | RLP encoding for transaction construction                                        | ✅ (EIP-155 legacy type-0, external-vector pinned) |
| 4.5  | ERC-1056 ABI encoding: function selectors, parameter encoding                    | ✅ (all read + write + …Signed calldata; 12 of 13 selectors pinned to 4byte.directory) |
| 4.6  | `IEthereumRpcClient` interface and default HTTP JSON-RPC implementation          | ✅ (read + write incl. receipts and gas estimation) |
| 4.7  | Event log parser: `DIDOwnerChanged`, `DIDDelegateChanged`, `DIDAttributeChanged` | ✅ |
| 4.8  | Create: key generation + address derivation (no on-chain tx needed)              | ✅ |
| 4.9  | Resolve: query events, replay to build DID Document (+ `versionId`/`versionTime`) | ✅ |
| 4.10 | Update: `setAttribute` for services, `addDelegate` for keys, `changeOwner`       | ✅ (incl. raw did/pub attributes; owner change ordered last) |
| 4.11 | Meta-transaction support (ERC-1056 `0x19 0x00` signed payloads)                  | ✅ (both contract generations' nonce schemes) |
| 4.12 | Deactivation: change owner to null address                                       | ✅ |
| 4.13 | Multi-network configuration and routing                                          | ✅ (`KnownNetworks`, per-network RPC clients) |
| 4.14 | Integration tests against a real EVM                                             | ✅ (Anvil via Testcontainers, env-gated; both vendored registry generations) |
| 4.15 | W3C conformance tests                                                            | ✅ 66/66 |

**Deliverable**: did:ethr full CRUD on any EVM network — **delivered** (issue #107). Real-EVM integration tests run against Anvil with the vendored registry bytecode of both deployed generations.

### Phase 5: W3C Test Suite & Polish (Week 12-14)

| Item | Description                                                                           |
| ---- | ------------------------------------------------------------------------------------- |
| 5.1  | W3C DID Test Suite CLI fixture generator for all 4 methods                            |
| 5.2  | Optional resolution HTTP endpoint for W3C did-resolution suite                        |
| 5.3  | Full W3C DID Test Suite run in CI — all 5 suites, all 4 methods                       |
| 5.4  | Fix any conformance failures                                                          |
| 5.5  | `NetDid.Extensions.DependencyInjection` package                                       |
| 5.6  | zcap-dotnet bridge: `IDidUrlDereferencer` + `IVerificationMethodResolver` integration |
| 5.7  | README, getting-started docs, per-method guides                                       |
| 5.8  | NuGet packaging and publish pipeline                                                  |
| 5.9  | Dual-identity pattern documentation and example                                       |
| 5.10 | Performance benchmarks for resolution (each method)                                   |

**Deliverable**: All W3C tests green for all 4 methods. NuGet packages published. zcap-dotnet integration verified.

---

## Appendix A: Dual-Identity Design Pattern

### A.1 Problem Statement

Some DID methods (notably `did:key`) are excellent for cryptographic operations — signing ZCAP invocations, issuing credentials, authenticating — because they are simple, offline-capable, and have no dependency on external infrastructure. However, `did:key` cannot carry service endpoints because the DID Document is algorithmically derived from the key alone. There is no place to advertise "here is my TurtleShell PDS at https://node1.example.com."

Conversely, methods like `did:webvh` and `did:ethr` support rich DID Documents with service endpoints, making them ideal for discovery. But they carry operational overhead: web hosting or on-chain gas costs.

### A.2 Solution: Pair a Signing Identity with a Discoverable Identity

Use **two DIDs that share the same underlying key material** but serve different purposes:

```
┌──────────────────────────────────────────────────────────────┐
│                        Alice's Identity                       │
│                                                               │
│  ┌─────────────────────────────┐                              │
│  │  Signing Identity           │                              │
│  │  did:key:z6Mkf...          │  ← Used for:                 │
│  │                             │    - ZCAP-LD invocation       │
│  │  (Ed25519 public key)       │      signing                  │
│  │                             │    - VC issuance              │
│  │  • Immutable                │    - Authentication            │
│  │  • No infrastructure        │    - Root ZCAP binding        │
│  │  • Offline-capable          │                              │
│  └─────────────────────────────┘                              │
│                 │                                              │
│                 │ Same Ed25519 key                             │
│                 │                                              │
│  ┌──────────────▼──────────────┐                              │
│  │  Discoverable Identity      │                              │
│  │  did:webvh:Qm...:alice.com │  ← Used for:                 │
│  │    OR                       │    - Service endpoint          │
│  │  did:ethr:0x1:0xabc...     │      discovery                │
│  │                             │    - TurtleShell PDS           │
│  │  • Has service endpoints    │      advertisement            │
│  │  • Updatable                │    - Replication peer          │
│  │  • alsoKnownAs links to     │      discovery                │
│  │    the did:key              │    - Public profile           │
│  └─────────────────────────────┘                              │
└──────────────────────────────────────────────────────────────┘
```

### A.3 How It Works

**Step 1: Generate a key pair and create a signer.**

```csharp
var keyGen = new DefaultKeyGenerator();
var keyPair = keyGen.Generate(KeyType.Ed25519);
var signer = new KeyPairSigner(keyPair, cryptoProvider);

// Or with an HSM-backed key store:
// var created = await keyStore.GenerateAsync(new KeyGenerateRequest(
//     new KeyOperationId(Guid.NewGuid().ToString("N")), "alice-main-key", KeyType.Ed25519));
// var signer = await keyStore.CreateSignerAsync(
//     "alice-main-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
```

**Step 2: Create the signing identity (did:key) from the SAME key.**

```csharp
var didKeyMethod = new DidKeyMethod(keyGen);
var signingIdentity = await didKeyMethod.CreateAsync(new DidKeyCreateOptions
{
    KeyType = KeyType.Ed25519,
    ExistingKey = signer,  // Same key from Step 1 — did:key is derived from its public key
});
// signingIdentity.Did = "did:key:z6Mkf..."
```

**Step 3: Create the discoverable identity using the SAME key.**

For did:webvh:

```csharp
var didWebVhMethod = new DidWebVhMethod(httpClient, cryptoProvider);
var discoverableIdentity = await didWebVhMethod.CreateAsync(new DidWebVhCreateOptions
{
    Domain = "alice.example.com",
    UpdateKey = signer,  // Same Ed25519 key, via ISigner (HSM-safe)
    Services = new[]
    {
        new Service
        {
            Id = "#pds-1",
            Type = "TurtleShellPds",
            ServiceEndpoint = "https://node1.turtleshell.id/instances/abc123"
        }
    },
    AdditionalVerificationMethods = new[] { /* optionally add the did:key reference */ }
});
```

**Step 4: Link them via `alsoKnownAs`.**

The discoverable identity's DID Document includes:

```json
{
  "id": "did:webvh:Qm...:alice.example.com",
  "alsoKnownAs": ["did:key:z6Mkf..."],
  "verificationMethod": [
    {
      "id": "#key-1",
      "type": "Multikey",
      "controller": "did:webvh:Qm...:alice.example.com",
      "publicKeyMultibase": "z6Mkf..."
    }
  ],
  "service": [
    {
      "id": "#pds-1",
      "type": "TurtleShellPds",
      "serviceEndpoint": "https://node1.turtleshell.id/instances/abc123"
    }
  ]
}
```

### A.4 Discovery Prerequisite

The dual-identity pattern does **not** include a built-in discovery mechanism. DID resolution is one-directional (DID → Document) — there is no reverse index from a `did:key` to the discoverable DIDs that reference it. The verifier must already know the discoverable DID through an **out-of-band channel** before the verification flow begins.

Typical out-of-band channels:

- **ZCAP delegation chain**: When a root ZCAP capability is delegated, the delegation context includes both the signing `did:key` and the discoverable DID. Downstream verifiers receive both through the chain.
- **Prior relationship**: During onboarding or initial key exchange, the entity shares both their signing and discoverable DIDs (e.g., in a DIDComm introduction, a trust registry entry, or an application-level profile).
- **Application registry**: The consuming application maintains a mapping of signing DIDs to discoverable DIDs, populated when identities are registered.

NetDid itself is agnostic to how the mapping is established — it only provides the tools to **verify** the link once both DIDs are known.

### A.5 Verification Flow

Given a ZCAP invocation signed by `did:key:z6Mkf...#z6Mkf...` and a previously known discoverable DID `did:webvh:Qm...:alice.example.com`:

1. Resolve `did:key:z6Mkf...` → get the Ed25519 public key.
2. Verify the ZCAP signature. ✅
3. If the verifier needs to discover the owner's PDS (for replication, for example):
   - Resolve the known discoverable identity `did:webvh:Qm...:alice.example.com`.
   - Verify that its DID Document contains a verification method with the same public key as the signing `did:key`. This proves the same entity controls both identities.
   - Verify that `alsoKnownAs` includes the signing `did:key`. This confirms the link is intentional, not coincidental.
   - Extract the `TurtleShellPds` service endpoint from the resolved DID Document.

### A.6 Security Considerations

- **Key equivalence verification is REQUIRED**: The verifier MUST confirm that the discoverable identity's DID Document contains a verification method with the same public key as the signing did:key. The `alsoKnownAs` claim alone is insufficient — anyone could claim it.
- **Bidirectional linking is RECOMMENDED**: Ideally both documents reference each other, but since did:key documents are algorithmic, the link from discoverable → did:key (via `alsoKnownAs`) combined with key equivalence is sufficient.
- **The signing identity (did:key) is the source of authority**: ZCAPs are bound to it, not to the discoverable identity. The discoverable identity is an index, not an authority.
- **Out-of-band channel integrity**: The security of the dual-identity pattern depends on the integrity of the channel through which the verifier learns the discoverable DID. If an attacker can substitute a different discoverable DID (one that shares the same key but points to a malicious PDS), the verifier would be misled. Applications SHOULD establish the mapping over an authenticated channel.

### A.7 NetDid Helper

NetDid provides a utility for verifying dual-identity relationships. Both DIDs must be known to the caller — NetDid does not perform discovery:

```csharp
public interface IDualIdentityManager
{
    /// Verify that two DIDs share the same key material and that the discoverable
    /// identity's alsoKnownAs includes the signing identity.
    /// Both DIDs must be provided by the caller (obtained out-of-band).
    Task<DualIdentityVerification> VerifyLinkAsync(
        string signingDid, string discoverableDid, CancellationToken ct = default);

    /// Extract service endpoints from a discoverable identity linked to a signing identity.
    /// Performs full verification (key equivalence + alsoKnownAs) before returning services.
    /// Both DIDs must be provided by the caller (obtained out-of-band).
    Task<IReadOnlyList<Service>> GetVerifiedServicesAsync(
        string signingDid, string discoverableDid, string? serviceType = null, CancellationToken ct = default);
}

public sealed record DualIdentityVerification
{
    public required bool KeysMatch { get; init; }
    public required bool AlsoKnownAsLinkPresent { get; init; }
    public required string? MatchedKeyId { get; init; }
    public bool IsValid => KeysMatch && AlsoKnownAsLinkPresent;
}
```

---

## Appendix B: Specification References

| Specification                    | URL                                                                                            | Version | Status             |
| -------------------------------- | ---------------------------------------------------------------------------------------------- | ------- | ------------------ |
| W3C DID Core 1.0                 | https://www.w3.org/TR/did-core/                                                                | 1.0     | W3C Recommendation |
| W3C DID Specification Registries | https://www.w3.org/TR/did-spec-registries/                                                     | 1.0     | W3C Note           |
| W3C DID Test Suite               | https://github.com/w3c/did-test-suite                                                          | —       | W3C WG Internal    |
| W3C DID Implementation Report    | https://w3c.github.io/did-test-suite/                                                          | —       | Auto-generated     |
| did:key Method                   | https://w3c-ccg.github.io/did-method-key/                                                      | —       | W3C CCG Final      |
| did:key Test Suite               | https://w3c-ccg.github.io/did-key-test-suite/                                                  | —       | CCG Report         |
| did:peer Method                  | https://identity.foundation/peer-did-method-spec/                                              | 2.0     | DIF Spec           |
| did:webvh Method                 | https://identity.foundation/didwebvh/                                                          | 1.0     | DIF Recommended    |
| did:webvh Info Site              | https://didwebvh.info/                                                                         | —       | Info/Tutorials     |
| ERC-1056 (did:ethr)              | https://eips.ethereum.org/EIPS/eip-1056                                                        | —       | ERC Draft          |
| did:ethr Resolver Spec           | https://github.com/decentralized-identity/ethr-did-resolver/blob/master/doc/did-method-spec.md | —       | DIF                |
| EthereumDIDRegistry Contract     | https://github.com/uport-project/ethr-did-registry                                             | —       | uPort              |
| Multicodec                       | https://github.com/multiformats/multicodec                                                     | —       | Multiformats       |
| Multibase                        | https://github.com/multiformats/multibase                                                      | —       | Multiformats       |
| Data Integrity (eddsa-jcs-2022)  | https://www.w3.org/TR/vc-di-eddsa/                                                             | —       | W3C CR             |
| BBS Signature Scheme             | https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-07.html                         | -07     | IETF CFRG Draft    |
| Data Integrity BBS Cryptosuites  | https://www.w3.org/TR/vc-di-bbs/                                                               | —       | W3C CR             |
| RFC 8785 (JCS)                   | https://tools.ietf.org/html/rfc8785                                                            | —       | IETF Proposed Std  |
| RFC 1035 (DNS)                   | https://tools.ietf.org/html/rfc1035                                                            | —       | IETF Standard      |

---

## Appendix C: Glossary

| Term                          | Definition                                                                                                                                                                                                                              |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **DID**                       | Decentralized Identifier — a URI that resolves to a DID Document without a centralized registry.                                                                                                                                        |
| **DID Document**              | A document containing public keys, service endpoints, and metadata associated with a DID. Can be represented as `application/did+ld+json` (JSON-LD, with `@context`) or `application/did+json` (plain JSON, without `@context`).        |
| **DID Method**                | A specification defining how to create, resolve, update, and deactivate a specific type of DID (e.g., did:key, did:ethr).                                                                                                               |
| **DID URL**                   | A DID plus optional path, query, and/or fragment components. Used to reference specific elements within a DID Document.                                                                                                                 |
| **Verification Method**       | A public key or other mechanism in a DID Document used to verify digital signatures or perform key agreement.                                                                                                                           |
| **Verification Relationship** | The purpose a verification method serves: authentication, assertion, key agreement, capability invocation, or capability delegation.                                                                                                    |
| **SCID**                      | Self-Certifying Identifier — used in did:webvh to cryptographically bind the DID to its genesis state.                                                                                                                                  |
| **ERC-1056**                  | Ethereum Improvement Proposal defining the `EthereumDIDRegistry` smart contract for lightweight identity management.                                                                                                                    |
| **Multicodec**                | A self-describing codec prefix system. Prepended to raw key bytes to indicate the key type.                                                                                                                                             |
| **Multibase**                 | A self-describing base encoding. The first character indicates the encoding (e.g., `z` = base58btc).                                                                                                                                    |
| **Numalgo**                   | "Numeric algorithm" — the variant selector in did:peer (0, 2, or 4), each defining a different generation and resolution algorithm.                                                                                                     |
| **ZCAP-LD**                   | Authorization Capabilities for Linked Data — an object-capability security model where capabilities are cryptographically delegatable tokens.                                                                                           |
| **BBS+ / BBS Signatures**     | A pairing-based signature scheme over BLS12-381 that supports multi-message signing, selective disclosure (revealing only chosen attributes), and zero-knowledge proof derivation. Standardized as IETF draft-irtf-cfrg-bbs-signatures. |
| **BLS12-381**                 | A pairing-friendly elliptic curve with two groups (G1, G2) and a target group (GT). G2 public keys (96 bytes) are used for BBS+ signing. Named after Barreto-Lynn-Scott with a 381-bit field.                                           |
| **Selective Disclosure**      | The ability for a credential holder to present only specific attributes from a signed credential without revealing the full credential, enabled by BBS+ proof derivation.                                                               |
| **JCS**                       | JSON Canonicalization Scheme (RFC 8785) — deterministic serialization of JSON for signing. Required by the `eddsa-jcs-2022` and `bbs-2023` Data Integrity cryptosuites.                                                                 |
| **Dual-Identity Pattern**     | Using a did:key (for signing) paired with a discoverable DID (did:webvh or did:ethr, for service endpoints), linked by shared key material and `alsoKnownAs`. The discoverable DID must be obtained out-of-band (see §A.4).             |
| **HLC**                       | Hybrid Logical Clock — used in the TurtleShell PDS for causal ordering across replicated nodes.                                                                                                                                         |
| **CRDT**                      | Conflict-free Replicated Data Type — data structures that can be replicated across nodes and merged without coordination.                                                                                                               |

---
