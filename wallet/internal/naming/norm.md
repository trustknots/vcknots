# Wallet naming norm, 2026-11-07

Scope: the wallet module.

## Rules in priority order

A higher rule wins when two disagree. Type names must be noun phrases on their own; the package name is never their head noun. A lone adjective or past participle is allowed only for an enumerated state/outcome, interface or not. Each row gives the test a reviewer applies to one name.

| # | Rule | Test on one name | Source |
|---|---|---|---|
| 1 | A method that satisfies an interface defined elsewhere keeps that name. A canonical name is used only with its canonical signature and meaning, and that meaning always gets that name. | Is there a stdlib interface or method with this name (`Read`, `Write`, `Close`, `String`, `Error`, `Format(fmt.State, rune)`, `MarshalJSON`, `Do(*http.Request)`, `Run(name, f)`)? Same signature and meaning? | Effective Go #interface-names: "Read, Write, Close, Flush, String and so on have canonical signatures and meanings"; "call your string-converter method String not ToString" |
| 2 | Go naming conventions (section "Go rules" below): package names, no stutter, no Get on getters, New/NewT, Err/…Error, initialisms, receivers, -er interfaces, test kits, MixedCaps. | The per-rule test in that section; the naming command covers most. | cited per rule |
| 3 | A domain concept uses the spec's term in Go case. It overrides rules 5 to 10, never rules 1 and 2. | `grep -i` the term in the cited specification; the Go name is that term. | `ubiquitous-language/report.md` |
| 4 | One name per concept, one concept per name, across all packages and the design. | Grep the name over the module and design: does every use mean the same thing? Does the concept appear under another name? | design §1 ("Verifier" names the role only) |
| 5 | A function that returns something without side effects gets a noun; one that does something gets a verb. | Would two calls with the same arguments differ, write state, or cost a round trip? Yes: verb. No: noun allowed. | Google Go Best Practices #function-and-method-names: "Functions that return something are given noun-like names. Functions that do something are given verb-like names." naming contract: "Name things by what they do or return." |
| 6 | An exported function's leading verb comes from the lexicon, and the function behaves as that row says. Unexported names may use other precise verbs (`decompress`, `admit`), but a lexicon verb keeps its row's meaning. | Read the code: locality, absence, side effects and idempotence match the row? | this norm (closed verb list) |
| 7 | No banned word except under its stated exception. | the naming command | below |
| 8 | A function returning only `bool` starts with `Is`, `Has`, `Can`, `Should`, `Contains`, `Equal` or `Match`; a name of that shape returns `bool`. | the naming command (predicate-shape) | stdlib (`time.Time.IsZero`, `strings.HasPrefix`, `reflect.Value.CanSet`, `slices.Contains`, `bytes.Equal`, `path/filepath.Match`); naming contract: `isX/hasX/shouldX`; go.dev/doc/comment #func: "reports whether" |
| 9 | The doc comment's first sentence starts with the name and uses the name's own verb. If the honest sentence needs another verb, rename to it. | Read the first sentence: `Run checks s…` fails; `Parse parses…` passes. | go.dev/doc/comment (doc comments begin with the name); comment contract: "try … a more precise name" first, "The prose is the identifier, respelled" |
| 10 | Two adjacent parameters of the same type that a caller could swap become fields of an options struct or distinct types. | Same type, adjacent, swap compiles? | naming contract ("Positional parameters of the same type are silently swappable"); Go form is an `Options` struct (`crypto/x509.VerifyOptions`) |

## Verb lexicon

"Local" means memory or a storage port on the device; "network" means a round trip to a party outside the wallet's deployment. Every exported function or method name starts with one of these verbs (rule 6) or is a noun (rule 5).

| Verb | Behaviour: reads/writes, locality, absence, side effects, idempotence, cost | Go precedent (verified) | Not for |
|---|---|---|---|
| `New`, `NewT` | Builds a value in memory from its arguments and validates them. No I/O. May start a resource only when the result owns its release (`Close`). | `errors.New`, `container/ring.New`, `bufio.NewReader`, `crypto/x509.NewCertPool`, `net/http/httptest.NewTLSServer` | rebuilding from storage (`Restore`); admission decisions (`Accept`) |
| `Open` / `Close` | Acquires a handle the caller must `Close`; may do I/O; absence is an error (`fs.ErrNotExist`). `Close` releases it. | `os.Open`, `database/sql.Open`, `io/fs.FS`, `io.Closer`, `os.File.Close` | a value with no `Close` (so not `oid4vp.Open`) |
| `Begin` | Starts a multi-step unit that must end in a named terminal call. | `database/sql.DB.Begin` (ends in Commit/Rollback) | one-shot operations |
| `Generate` | Creates new random secret material. Not idempotent. | `crypto/ecdsa.GenerateKey`, `crypto/ed25519.GenerateKey` | deterministic derivation (use a noun) |
| `Restore` | Rebuilds a value from its own earlier `Record()`/`Checkpoint()` output, re-checking every invariant. Pure. | none (api: 0) | reading storage (`Get`) |
| `Get(key)` | Keyed read of local state. Never a network round trip. No side effects, idempotent, cheap. Absence: the zero value when it returns no error; a NotFound sentinel when it returns an error. | `net/http.Header.Get`, `net/url.Values.Get`, `os.Getenv`, `expvar.Get` (nil when absent); x/crypto `autocert.Cache.Get` (`ErrCacheMiss`) | getters (rule 2); network reads (`Fetch`) |
| `Lookup(key)` | Keyed read where absence is a normal branch: `(v, ok bool)`, or nil. May ask a system service. | `os.LookupEnv`, `reflect.StructTag.Lookup`, `flag.Lookup`, `os/user.Lookup`, `net.LookupHost`; CodeReviewComments #in-band-errors uses `Lookup … ok=false` | absence that is a fault (`Get` + ErrNotFound) |
| `Load` / `Store` | Read / overwrite the current value of shared state another goroutine may change, or read a named file-backed resource into memory. `Load` absence: `ok bool`. `Store` is idempotent. | `sync.Map.Load`, `sync.Map.Store`, `sync/atomic.Value.Load`, `sync/atomic.Value.Store`, `time.LoadLocation`, `crypto/tls.LoadX509KeyPair` | versioned storage ports (`Get`/`Put`); network (`Fetch`) |
| `Fetch` | Network round trip that reads an existing remote resource (GET-like, idempotent on the remote). Takes `ctx`; may fail transiently; result untrusted until verified. | none in stdlib (api: 0). Google Go Style Decisions #getters: "a different word like Compute or Fetch can be used in place of Get" for remote or costly work | calls that make the remote mint something new (`Attest`, `Request…`); local reads |
| `List` | Returns every entry of a collection as a snapshot. Local. | none (api: 0); stdlib uses nouns (`os.ReadDir`) | filtered reads (`Find`) |
| `Find` | Searches by predicate or pattern, not by exact key. Pure over data in hand. Absence: nil, -1, or a not-found error. | `regexp.Regexp.FindString`, `slices.IndexFunc`, `os.FindProcess` | exact-key reads (`Get`/`Lookup`) |
| `Read` / `Write` | Moves bytes with `io.Reader`/`io.Writer` meaning, or a whole file. | `io.Reader`, `io.Writer`, `os.ReadFile`, `os.WriteFile`, `strings.Builder.WriteString` | keyed records |
| `Set` | Assigns a field or keyed entry in memory, replacing it. No error, idempotent. | `net/http.Header.Set`, `os.Setenv` | storage ports (`Put`) |
| `Add` | Appends to a collection the receiver owns, keeping existing entries. | `net/http.Header.Add`, `crypto/x509.CertPool.AddCert`, `sync.WaitGroup.Add` | replacement (`Set`) |
| `Put` | Writes one entry to a storage port under its key, create or replace (here with compare-and-set on a version). Returns an error. | x/crypto `autocert.Cache.Put`; `sync.Pool.Put` ("adds x to the pool") | in-memory maps (`Set`); shared state (`Store`) |
| `Delete` | Removes an entry by key. Idempotent: absent is success, except for `wallet.Repository.Delete` below. | `sync.Map.Delete`, `expvar.Map.Delete`; x/crypto `autocert.Cache.Delete` ("If there's no such key … returns nil") | removal that fails when absent (`Remove`) |
| `Remove` | Removes a named item and fails when it is absent, or removes an element the caller holds. | `os.Remove`, `container/list.List.Remove` | idempotent ports (`Delete`) |
| `Release` | Gives back a lease without destroying the thing. | `os.Process.Release` | deleting data |
| `Parse` | Text or bytes in a defined syntax → typed value. Syntax checks only, no trust decision, no I/O, deterministic. | `strconv.ParseInt`, `net/url.Parse`, `crypto/x509.ParseCertificate`, `crypto/x509.ParseRevocationList`, `time.Parse` | filling a caller's pointer from JSON (`Unmarshal`); signatures (`Verify`) |
| `Decode` / `Encode` | Converts between two representations of the same data (base64, hex, PEM), or streams values through a Decoder/Encoder. | `encoding/base64.Encoding.DecodeString`, `…EncodeToString`, `encoding/pem.Decode`, `encoding/hex.DecodeString`, `encoding/json.Decoder.Decode`, `encoding/json.Encoder.Encode` | a whole buffer into a Go value (`Unmarshal`) |
| `Unmarshal` / `Marshal` | Converts a complete buffer to or from a caller-supplied Go value, driven by its type. | `encoding/json.Unmarshal`, `encoding/json.Marshal`, `encoding/asn1.Unmarshal`, `encoding/asn1.Marshal`, `encoding.TextMarshaler`, `crypto/elliptic.UnmarshalCompressed` | a grammar of its own into a domain type (`Parse`) |
| `String` / `Format` / `Append` | Text rendering: `String` is the default form (`fmt.Stringer`); `Format` uses a layout or base; `Append` writes into a caller buffer. | `fmt.Stringer`, `time.Time.Format`, `strconv.FormatInt`, `strconv.AppendInt` | wire bytes (`Marshal`/`Encode`) |
| `Canonicalize` | Transforms to the one form a spec defines, so equal content hashes equal. Pure. | `encoding/json/jsontext.Value.Canonicalize` | normalization no spec defines |
| `With` | Returns a copy with one thing changed; the receiver is unchanged. | `context.WithValue`, `net/http.Request.WithContext`, `log/slog.Logger.With` | in-place mutation |
| `Verify` | Decides whether data is authentic and may be trusted: signature, certificate path, proof, integrity digest, and the claims that decide trust (validity time, purpose, audience, nonce). Keys and anchors come from the caller. Returns error (bool for a primitive). | `crypto/ed25519.Verify`, `crypto/ecdsa.Verify`, `crypto/x509.Certificate.Verify` (also checks time and key usage), `crypto/x509.VerifyOptions`, `crypto/x509.Certificate.VerifyHostname` | our own config's consistency (`Validate`); syntax (`Parse`) |
| `Validate` | Checks a value against its own type's rules. No keys, no I/O, no outside expectation. Returns nil or the first broken rule. | `crypto/rsa.PrivateKey.Validate` (the only exported stdlib Validate) | authenticity (`Verify`); bool results (`Is…Valid`) |
| `Check<Property>` | Tests one named property; nil or an error saying why it fails. | `crypto/x509.Certificate.CheckSignatureFrom`, `crypto/x509.RevocationList.CheckSignatureFrom` | bare `Check`; `Check<Object>` |
| `Is`/`Has`/`Can`/`Should`/`Contains`/`Equal`/`Match` | Predicate, returns bool, pure. `Match` may also return the match set of a query over candidates. | `time.Time.IsZero`, `net/netip.Addr.IsValid`, `strings.HasPrefix`, `reflect.Value.CanSet`, `slices.Contains`, `bytes.Equal`, `path/filepath.Match` | error results |
| `Resolve` | Follows a reference or identifier to what it denotes, possibly over the network, and returns it authenticated, or fails. | `net.ResolveTCPAddr` (does DNS), `net/url.URL.ResolveReference`, `log/slog.Value.Resolve`, `net.Resolver`; specs: DID resolution, HAIP §6.1.1 "key resolution", TSL tsl:840 "Resolve the Status List Token" | keyed local reads |
| `Sign` | Produces a signature over a message with a key the caller names. May prompt the user (`key.ErrCancelled`). | `crypto/ed25519.Sign`, `crypto/ecdsa.SignASN1`, `crypto.Signer` | MACs, hashing |
| `Send` | Transmits an outbound message to a remote party. Network, not idempotent. | `net/smtp.SendMail` | GET-like reads (`Fetch`) |
| `Hash`, `Sum`, `Clone`, `Cut`, `Join`, `Split` | Pure transforms named by their stdlib meaning. | `crypto/sha256.Sum256`, `slices.Clone`, `maps.Clone`, `strings.Cut`, `strings.Join` | anything with effects |
| `Do` | Only "send this `*http.Request`, return its response", or "call f once". | `net/http.Client.Do`, `sync.Once.Do` | anything else (banned) |
| `Run` | Only "run a process to completion" or "run a named subtest". | `os/exec.Cmd.Run`, `testing.T.Run` | anything else (banned) |

Domain verbs. None has a stdlib precedent with this meaning: most have no exported stdlib function at all, and where the word exists it means something else (`net.Listener.Accept`, `go/build.Import`, `reflect.Select`, `testing.T.Fail`, `go/types.Package.Complete`). The meaning is fixed here, and the spec anchor is where the word comes from.

| Verb | Behaviour | Spec anchor | Not for |
|---|---|---|---|
| `Accept` | Pure admission decision over parsed, verified inputs: returns the aggregate or a refusal. No I/O. | vci:1233 `credential_accepted` | pipelines that read raw bytes or store (`Receive`). `net.Listener.Accept` means something else and is not a precedent. |
| `Receive` | Takes an inbound artefact from outside (raw bytes or an invocation URL), parses, resolves and verifies it, then stores it or starts a flow. I/O. | vci "Credential Offer", vp "Authorization Request" | pure decisions (`Accept`) |
| `Import` | `Receive` for an artefact that arrived outside any protocol (file, QR, fixed key); no Credential Issuer. | design §3 | protocol arrivals |
| `Present` | Builds a Presentation of a stored Credential for a Verifier, signing with the holder key. | tsl:300 "presents"; OID4VP Verifiable Presentation | storage |
| `Attest` | Produces a new signed attestation about keys or the wallet instance from a host-supplied signer. Not idempotent. | vci Appendix D (Key Attestation), vci:1546 (Wallet Attestation, "provided by the Wallet Provider") | retrieval of an existing document (`Fetch`) |
| `Authenticate` | Establishes who sent a request by verifying it under one Client Identifier Prefix; returns the authenticated identity; fails closed. | haip:295 "to authenticate the Verifier" | credential proofs (`Verify`) |
| `Select`, `Approve`, `Decline` | User consent steps on a Session; pure state transitions. | design §2 S1 to S6 | policy choices (`Pick`) |
| `Pick` | Chooses one instance among Usable instances of a Dataset by policy R1; `ok=false` when none. Pure. | design R1 | user choices (`Select`) |
| `Defer`, `Resume`, `Complete`, `Fail`, `FailByUser` | Issuance state transitions; `FailByUser` records user refusal. `Resume` means only "leave Deferred". | vci Deferred Credential Endpoint | rebuilding from a checkpoint (`Restore`) |
| `Bind` | Attaches keys to an Issuance as its bound keys. | vci "key binding" | generation alone (`Generate`) |
| `Refresh` | Replaces lapsed state with a fresh copy from its remote source and writes it. Network. | bsl:345 `refresh`; vci:1650 Refresh Token | first reads (`Fetch`) |
| `Request<Message>` | Sends the spec-named request (Token, Credential, Deferred Credential, Nonce) and processes its response. Network, not idempotent. `net/http/cgi.Request` is a noun, not a precedent. | vci "Credential Request", "Token Request" | GET-like reads (`Fetch`) |

## Disambiguation

| Pair | Rule |
|---|---|
| Get / Fetch / Load / Lookup / Find | Network → `Fetch`. Local exact key, absence is a fault → `Get`. Local exact key, absence is a branch → `Lookup` with `ok`. Shared mutable state or a named file → `Load`. Predicate or pattern → `Find`. |
| Parse / Decode / Unmarshal | A grammar of its own (DER, compact JWS, DID URL) → `Parse`. A byte-level encoding or a stream → `Decode`. A whole buffer into the caller's Go value → `Unmarshal`. |
| Verify / Validate / Check | Trust in data from outside → `Verify`. Consistency of a value we own → `Validate`. One named property → `Check<Property>`. |
| Put / Set / Store / Save | Storage port write with an error → `Put`. In-memory assignment without error → `Set`. Shared state paired with `Load` → `Store`. `Save` has no precedent and is not used. |
| New / Make / Open | In-memory construction → `New`. `Make` is not used (stdlib uses it only in `reflect` and `go/constant`). A handle that must be closed → `Open`. |
| Close / Release / Delete / Remove | End a handle → `Close`. Give back a lease → `Release`. Idempotent removal by key → `Delete`. Removal that fails when absent → `Remove`. |
| Format / String / Encode / Marshal | Human text → `String` (default) or `Format` (layout). Representation change → `Encode`. Go value to bytes → `Marshal`. |
| Accept / Receive / Import | Pure decision → `Accept`. Raw inbound bytes through to stored state → `Receive`. The same without a protocol → `Import`. |
| Restore / Resume | Rebuild from a Record or Checkpoint → `Restore`. Continue a deferred step → `Resume`. |

`wallet.Repository.Delete(ctx, id, added)` and its implementations are a narrow exception to the `Delete`/`Remove` distinction: they keep the public name and return `wallet.ErrNotFound` when the record is absent. This preserves the existing record-deletion contract without an API rename. `key.Store.Delete`, `Credentials.Delete`, `Repository.DeleteGrant` and `Repository.DeleteGrantKey` keep their idempotent absence behavior; the record exception does not extend to them.

## Banned and restricted words

Applies to the whole identifier or its leading word, exported or not. Each syntactic hit is reported by the naming command; an exception that the script cannot recognise by signature is listed here and needs the owner's agreement, not an ignore.

| Word | Reason | Allowed exception |
|---|---|---|
| `Do` | Says that something happens, not what happens to data | Same meaning as `net/http.Client.Do` (a `*http.Request` parameter) or `sync.Once.Do` (`f func()`); the script recognises both |
| `Run` | As above; next to `t.Run` in a test it reads as a subtest | `os/exec.Cmd.Run`, `testing.T.Run` meanings; recognised for `Run(name string, f func(…))` |
| `Handle`, `Process`, `Perform`, `Execute`, `Manage` | Grab-bag verbs (naming contract: "name the single responsibility instead") | Implementing `slog.Handler.Handle` (recognised), `http.Handler`, or `text/template.Template.Execute` meaning |
| `Prepare` | Says "before something", not what | `database/sql.DB.Prepare` meaning (compile a statement) |
| `Make` | Go constructs with `New` (Effective Go `ring.New`; Go blog "Simplify function names") | none |
| `Init`, `Initialize`, `Setup`, `Ensure` | Hide what state is created | `func init()` |
| `Obtain`, `Retrieve` | Do not say local, remote or newly minted | none; pick `Get`, `Fetch`, `Attest` or `Generate` |
| `Check` bare, `Check<Object>` | Does not say which property holds | `Check<Property>` (restricted; reviewer confirms the word names a property) |
| `Get` on a getter | Effective Go #getters: "it's neither idiomatic nor necessary to put Get into the getter's name"; Google Decisions #getters: "Prefer starting the name with the noun directly" | `Get(key)` per the lexicon (restricted: reviewer confirms local) |
| `Compute` | Google Decisions allows it "in place of Get" for costly work | Prefer the noun; use only for a documented costly derivation |
| `To<T>` conversions | Effective Go: "call your string-converter method String not ToString" | none; name the result (`ecdsa.PublicKey.ECDH`) |
| Suffixes `Manager`, `Helper(s)`, `Util(s)`, `Data`, `Info`, `Handler`, `Processor`, `Impl`, `Wrapper`; agent nouns of banned verbs (`Runner`, `Doer`…), `Checker` restricted | Name no responsibility (naming contract; Google Best Practices #util-packages for the package form). Extending them to identifiers is this norm's choice, not a quoted Go rule. | A spec term (`TransactionData`, `HashData`: vc-di-eddsa §3.2.4 "Return hashData as the hash data"); a type implementing `http.Handler` or `slog.Handler` |
| Packages `util`, `utils`, `common`, `misc`, `api`, `types`, `interfaces`, `helper`, `model`, `base`, `testhelper`, any `*util*` | CodeReviewComments #package-names: "Avoid meaningless package names like util, common, misc, api, types, and interfaces"; Google Best Practices #util-packages; Google Decisions #package-names ("helper, model, testhelper") | none |

## Go rules that apply here

| Rule | Test | Source |
|---|---|---|
| Package names: lower case, one word, unbroken, no underscores; named for what the call site reads | `fixture.Key(t, alg)` reads; `testutil.Key` does not | Effective Go #package-names ("lower case, single-word names"); Go blog package-names ("short and clear"); Google Decisions ("Multi-word package names should remain unbroken and in all lowercase"); Google Best Practices ("consider what the callsite will look like") |
| No stutter: an exported name does not repeat its package; `pkg.Pkg` is fine for the central type | lower-case name starts with the package name and is longer → rename (`key.Spec` omits the prefix); `credential.Credential` passes | Go blog ("the names for those contents need not repeat the package name"; "A function named New in package pkg returns a value of type pkg.Pkg"); CodeReviewComments #package-names (`chubby.File`); Google Decisions #repetition (`widget.NewWidget -> widget.New`) |
| Getters have no `Get`; setters are `SetX` | method with no parameters starting `Get` → hit | Effective Go #getters |
| Constructors: `New` for the package's central type, `NewT` otherwise | `issuance.New…` vs `presentation.NewSession` | Effective Go (`ring.New`); Go blog Simplify function names |
| Sentinel errors are `ErrX`, error types are `XError`; `X` names the condition, without `Failed` | `errors.New` var not `Err…`, or ending `Failed`/`Error` → hit | stdlib: `os.ErrNotExist`, `database/sql.ErrNoRows`, `crypto/rsa.ErrVerification`, `strconv.ErrSyntax`, `io/fs.PathError`, `strconv.NumError`, `crypto/x509.UnknownAuthorityError`; staticcheck ST1012 "Poorly chosen name for error variable". Error strings: CodeReviewComments #error-strings ("should not be capitalized … or end with punctuation") |
| One-method interface: method + `er` (qualifier allowed) | name contains the method and ends `er`/`or` | Effective Go #interface-names; `io.Reader`, `fmt.Stringer`, `crypto.Decrypter` (Go spells it `-er`), `io.ByteReader`, `net/http.RoundTripper` |
| Exception for a data source: an interface whose one method returns existing members of a set by key may take the set's noun | the method creates nothing | `io/fs.FS` (one method, `Open`) |
| Enum constants prefix their full type name (`StateOpen`, `KeyBindingMethodJWK`) | exported package constants whose named type is declared in the same package; the value suffix starts with an uppercase letter or digit; constants of foreign types such as `time.Duration` keep their names | Wallet enum convention |
| Func types end in `Func` | `type Signer func(…)` → `SignFunc` | stdlib: `net/http.HandlerFunc`, `context.CancelFunc`, `bufio.SplitFunc` (no written rule found) |
| Initialisms keep one case: `ID`, `URL`, `URI(s)`, `JWT`, `JWK`, `JWS`, `JOSE`, `DID`, `CRL`, `SAN(s)`, `DNS`, `HTTP`, `JSON`, `TLS`, `RDFC`, `DER`; a mixed-case spec name keeps the spec's spelling everywhere: `EdDSA`, `DPoP` | the naming command (initialism) | CodeReviewComments #initialisms ("Words in names that are initialisms or acronyms … have a consistent case"); Google Decisions #initialisms |
| Receiver names: one or two letters, the same on every method, never `this`/`self`/`me` | the naming command (receiver-name) | CodeReviewComments #receiver-names; Google Decisions #receiver-names; staticcheck ST1006, ST1016 |
| Unexported means lower-case first letter, not a `_` prefix | name starts with `_` → hit | Effective Go #mixed-caps ("MixedCaps or mixedCaps rather than underscores") |
| Test kits: package `<subject>test`; entry `Test<Subject>` taking the subject; doubles named by the behaviour they emulate | `keytest.TestStore(t, s)`; doubles use behaviour-specific names | stdlib packages `net/http/httptest`, `testing/fstest`, `testing/iotest`, `testing/slogtest`; entries `testing/fstest.TestFS`, `testing/iotest.TestReader`, `testing/slogtest.TestHandler`; Google Best Practices "append the word test to the original package name", "naming the stubs according to the behavior they emulate" |
| Renaming an exported name is a contract change: list the callers, and add a `Deprecated:` paragraph if the name has been published | the new wallet API is unreleased, so today's renames need only the caller list | naming contract ("Change a public contract as a deliberate act"); go.dev/doc/comment (Deprecations) |

## Domain nouns

Use the specification term in Go case: CredentialIssuer, VerificationMethod, Relationship, Thumbprint, TransactionData, Status List, Key Attestation and Wallet Attestation. Verifier names the OID4VP role.

| Concept | Name |
|---|---|
| durable aggregate form | Record / Restore |
| frozen approved selection | presentation.Snapshot |
| batch admission into an issuance | Issuance.Add |
| inbound artefact through the trust pipeline | Receive |
| signature callback | SignFunc |
| attestation signer | KeyAttester / WalletAttester |
| EdDSA Data Integrity suite | EdDSARDFC2022 |
| leaf SANs | DNSNames and URIs remain separate |

## What the naming command reports and cannot see

The repository command is `go run ./internal/naming -root .`. Package discovery uses `go list -json ./...`. Tests are compiled by the other gates; their declarations are not subject to the identifier checks. New packages are covered without maintaining a directory list.

The command fails on hits or unresolved restricted uses. It checks banned words, predicate/result shape, initialisms, stutter for package-qualified names (not receiver-qualified methods or fields), package names, function types, receivers, type noun phrases and enum prefixes. Enum types and inferred constant types are resolved with `go/types`, including aliases and inherited const types; compilation remains a separate gate. A single-method interface still needs a reviewed data-source exception when its name is a noun.

For the lexicon it checks result shapes of Parse, Verify, Validate and Check, Set's lack of an error result, Fetch's context argument or context-bearing receiver, and directly named network/file effects under pure or local verbs. `httpfetch.Do` keeps the HTTP Do meaning. `presentation.Match` returns the query match set and `Session.Matches` names that set. `hashData`, `TransactionData` and `SourceVerifierInfo` keep their specification terms.

Type names are noun phrases without relying on the package as a head noun. A lone adjective or participle is forbidden except when it names a state or outcome the code enumerates as a State/Outcome value, whether or not an interface exists. `issuance.Completed`/`Failed` and `presentation.Presented`/`Declined` qualify; credential events do not. The checker recognizes listed adjectives and lone words ending in -ed, -able or -ible; noun exceptions are Seed, Feed, Bed and Speed. It derives state/outcome exceptions from enum constants; Presented corresponds to OutcomeDelivered.

Reviewed Check properties are explicit exceptions: credential.CheckUsable/checkCurrent/checkStatusUsable; presentation.checkCombinationAnswered; dataintegrity.checkNothingDropped/checkBlankNodeBounds; soft.checkPublicMatchesPrivate; x509chain.checkNotRevoked/checkCertNotRevoked; fedchain.checkPathLengthAllowed/checkEntityTypeAllowed/checkNoNull/checkActive/checkSubordinateClaimsAllowed; issuance.checkIssuedFits/checkDatasetShared/checkFieldsFitState. Each names a property: usability, current validity, no dropped statements, bounded blank nodes, matching public/private keys, no revocation, permitted path length/entity type/subordinate claims, no nulls, active context, issued batch fitting its bound keys, shared dataset, and stored fields fitting state. New Check names remain restricted until reviewed.

Reviewed port names are exceptions at their declaring packages:

- `wallet.Repository.Get`: reads a local record by credential ID through a versioned storage port.
- `storage/mem.Repository.Get`: implements the Repository's keyed local read.
- `wallet.RootsOfTrust`: returns configured trust anchors by purpose without creating them (the data-source exception).
- `format/sdjwtvc.TypeMetadata`: returns an existing metadata document by URI (the data-source exception).

Each registration matches the rule, package path and type or receiver-qualified method name.

It cannot establish:

- transitive effects or calls through unknown functions, aliases, interfaces, callbacks or external wrappers; a Fetch's actual network round trip and a Get's storage locality;
- whether a noun-named function is pure, whether a Check suffix is truly a property, or the absence/idempotence semantics of an unknown operation;
- every adjective or participle in English, or whether an arbitrarily named enumerated value describes the right domain state;
- concept collisions, spec-term correctness, the doc-sentence verb, swappable same-typed parameters and inconsistent word order inside errors;
- names in prose outside Go blocks, or each design block's actual package.

A green command establishes these syntactic checks, not compliance with every semantic row. The reviewed inventory supplies the remaining evidence.
