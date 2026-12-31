# Server-Generated Polymorphic Language — Architecture Specification

**Status:** Architecture draft  
**Scope:** Language protection model, compiler responsibilities, generated virtual machines, runtime, hardware trust, provisioning, and distribution  
**Intentionally unspecified:** Frontend syntax, compiler IR, and detailed configuration schema

> **Informal description:** “It basically does a bunch of random shit that somehow does what you programmed it to do.”

The language is intended to make reverse engineering exceptionally expensive by generating a new, semantically equivalent execution implementation rather than merely applying conventional obfuscation to a stable executable. Its implementation combines compiler-generated state machines, constraint-generated instruction semantics, polymorphic memory representations, nested virtual machines, hardware-backed isolation, and (in online mode) server-controlled provisioning and mutation.

This document records the agreed architecture and distinguishes firm requirements from implementation choices that remain open.

---

## 1. Goals and design principles

### 1.1 Primary goal

Make understanding, modifying, or reproducing a protected program prohibitively expensive in practice, especially across different generated binaries and online execution instances.

The design does **not** claim that reverse engineering is mathematically impossible. Code executing on a machine controlled by an attacker may ultimately be observed or manipulated. The objective is to make each analysis effort expensive, non-reusable, and difficult to automate.

### 1.2 Core principles

1. **Generate implementations, not just opcode mappings.** Instruction behavior, program structure, and execution representations are generated together.
2. **Make each production artifact different.** Equivalent source programs can produce structurally unrelated binaries and VM implementations.
3. **Keep the generation machinery private.** The compiler and VM generator are not shipped to application users.
4. **Move security decisions into the compiler.** Security invariants should not depend on fragile user configuration.
5. **Use hardware trust where available and required.** TPM and TEE capabilities have distinct roles.
6. **Keep online and offline modes separate.** Online mode requires the server; offline mode never contacts it.
7. **Preserve the program's intended outcome, not its internal execution trace.** Internal operations, scheduling, and timing may vary while required external behavior remains correct.
8. **Optimize network activity.** Network operations should be prepared asynchronously, scheduled early enough to avoid unnecessary stalls, and kept small and relatively infrequent.

### 1.3 Target platforms

| Operating system | x86-64 | ARM64 |
|---|---:|---:|
| Windows | Target | Target |
| Linux | Target | Target |

The compiler uses LLVM for native code generation and platform integration where appropriate. The protected VM backend is independent of LLVM's machine-code representation. The language frontend is pluggable.

The frontend architecture and common IR are intentionally left for a later design pass.

---

## 2. High-level architecture

The system consists of the following major components:

- **Private compiler:** Accepts source through one of the supported frontends, performs analysis and transformations, and generates platform-specific artifacts.
- **Constraint-based VM generator:** Produces the instruction semantics, VM implementation, state machine, and generated program representation.
- **Native backend:** Uses LLVM for ordinary native components, bootstrap code, boundary stubs, and platform-specific integration.
- **Client bootstrap/runtime:** Performs initialization, capability checks, attestation, VM loading, local execution management, and communication.
- **TPM integration:** Maintains device-bound secrets and persistent application-specific state.
- **TEE providers:** Supply platform-specific hardware-isolated execution when required by the program.
- **Online protection server:** Generates and provisions execution material, validates attestations, manages binary registration, and applies enforcement decisions.
- **Distribution service:** Supplies unique generated binaries and replenishes its artifact pool.

### 2.1 Compiler pipeline (conceptual)

```text
Pluggable language frontend
          |
          v
Common semantic representation   [details deferred]
          |
          v
Static analysis and dependency analysis
          |
          v
Security-policy resolution and execution planning
          |
          +-----------------------------+
          |                             |
          v                             v
Native / platform backend        Protected VM generator
(LLVM where suitable)            (constraint-generated semantics)
          |                             |
          +--------------+--------------+
                         |
                         v
             Packaging and provisioning metadata
```

The compiler is responsible for far more than lowering syntax. It plans execution placement, identifies security boundaries, determines dependencies, constructs concurrency opportunities, and prepares the protected execution representation.

### 2.2 Private compiler and generator

The compiler, constraint sets, VM-generation machinery, and server-side generation implementation are private. They are not distributed with ordinary application binaries.

The server has the generation and execution logic needed to construct and evaluate the same generated computations as the client. Offline artifacts are generated before distribution; online artifacts and VM material can be generated or provisioned on demand.

---

## 3. Deployment modes

Online and offline are mutually exclusive build/deployment modes. There is no automatic online-to-offline fallback.

### 3.1 Online mode

Online programs require the protection server for execution.

Characteristics:

- The server provides generated VM implementations, instruction semantics, and encrypted program material.
- Protected code and VM material can change between requests and executions.
- Secrets and execution material are short-lived and rotate between runs or provisioning epochs.
- Attestation and authorization are server-validated.
- The server can replace active execution material, revoke a session, reject a device, or issue an error.
- Runtime network operations are scheduled asynchronously where possible.
- If the server is unavailable when required material or authorization is needed, execution cannot continue. There is no offline fallback.

The VM 1 and VM 2 execution stages may maintain a session for the duration of a program run. Other provisioned material is one-use or epoch-bound as appropriate.

### 3.2 Offline mode

Offline programs must execute with no network connectivity, including on first launch.

Characteristics:

- Every VM and data item required for execution is shipped with the artifact.
- VM data is stored alongside its VM code in encrypted form.
- The encryption secret is derived or recovered locally using TPM-protected provisioning state.
- Generated instruction semantics remain fixed for that particular binary across executions.
- A new download/build produces a different generated artifact and instruction implementation.
- No server attestation, remote key service, remote mutation, or server enforcement is required at runtime.
- Developers may implement their own activation or network behavior in their application code, including protected code, but this is outside the language's offline protection service.
- Local TEE requirements are checked locally. A required but unavailable TEE causes execution to fail before protected VM code runs.

Offline does not mean unprotected. It means the protection material is locally provisioned and self-contained.

### 3.3 Mode comparison

| Property | Offline | Online |
|---|---|---|
| Network needed to launch | No | Yes |
| First-launch connectivity | None | Required |
| VM generation | Build/download time | Server-side, on demand or from a generated pool |
| Instruction semantics | Fixed for the artifact | Can vary between sessions/runs |
| Runtime code mutation | Not provided by the protection service | Supported |
| Remote attestation | No | Yes |
| Server-side revocation | No | Yes |
| Server availability required | No | Yes |

---

## 4. Security levels and annotations

Security levels are frontend-visible annotations. Their exact syntax is frontend-specific; the compiler receives equivalent semantic metadata.

### 4.1 Standard levels

The standard ordering, from least to most protected, is:

```text
native < none < instant < fast < quick < normal < safe < secure < max
```

`default` is not an ordinary level. It is a special inheritance/reset annotation.

| Annotation | Meaning |
|---|---|
| `native` | Executes outside the VM. Native code is treated as attacker-controlled and untrusted. This is a placement, not an ordinary VM protection mode. |
| `none` | Executes in VM 1, but has no optional obfuscation or optional network protection. The compiler may optimize it aggressively. |
| `instant` | Minimal protection overhead. |
| `fast` | Very low protection overhead. |
| `quick` | Low overhead with additional protection. |
| `normal` | Balanced default-style protection. |
| `safe` | Stronger protection. |
| `secure` | Very strong protection. |
| `max` | Maximum standard VM protection. |
| `default` | Resolve to the global default, regardless of an enclosing scope's override. |

`none` does not mean native execution. Native execution is separately requested and is below `none` in the downgrade ordering.

In online mode, the executable still performs the mandatory global online bootstrap and authorization even when a particular function or variable is marked `none`. `none` disables optional protection features for that annotated code; it does not bypass the executable's deployment mode.

### 4.2 TEE annotation

TEE is an execution-isolation annotation layered on top of `max`, not another ordinary standard level.

- TEE code receives maximum-level protection inside a hardware-isolated execution domain.
- TEE annotations may apply to code scopes such as functions, classes, or standalone scopes.
- TEE cannot be selected as a global or file-level scope.
- A TEE scope cannot directly access arbitrary state outside its isolation domain.
- Data crossings must use explicit generated boundary interfaces and normal security downgrade rules.
- Returning a value from a TEE function is allowed, subject to the normal downgrade rules for the receiving context.
- The compiler may merge TEE scopes when shared data or hardware resource limits make separate domains impractical.

TEE is both a protection requirement and an execution-placement requirement. It must not be silently reduced to ordinary software virtualization.

### 4.3 Scope and override hierarchy

Security annotations can apply at:

1. Global scope.
2. File scope.
3. Class scope.
4. Function or method scope.
5. Variable scope.

A more-specific explicit annotation overrides an enclosing annotation for that entity. `default` is special: it resets to the global default rather than inheriting the immediate parent.

A frontend may expose a `secure`-style modifier on variables, but its exact syntax is not specified here. The compiler treats it as a variable security annotation.

### 4.4 Downgrade rules

Lowering security is permitted only within defined compiler rules.

- Any downward transition of one standard level normally emits a warning.
- A downward transition of two or more levels is a compilation error.
- The one-level warning is suppressed when the source level is `fast` or lower.
- The two-or-more-level error rule still applies.
- Passing a protected variable to a lower-security function counts as a downgrade.
- Copying a secure variable into a lower-security variable does not cause the destination to inherit the source's security annotation; it is a downgrade and is checked accordingly.
- A lower-security operation inside a `safe`-or-higher scope is subject to the same rules and can therefore fail compilation.
- Native execution is below `none` and follows these downgrade rules.

The compiler must perform these checks across calls, arguments, assignments, returns, aliases, and generated boundary interfaces.

### 4.5 Configuration philosophy

The configuration system is intentionally small and not tightly specified at this stage.

- Security annotations are expressed in source/frontend code.
- Configuration may contain feature-specific booleans, integers, probabilities, weights, numeric parameters, or named presets where useful.
- There is no universal normalized security score.
- Feature-specific values should have meaningful types and ranges.
- Security invariants and mandatory requirements are compiler-enforced and cannot be disabled by ordinary configuration.
- The compiler should reject invalid or contradictory configuration rather than silently weakening protection.
- Hardware minimum requirements and installation location may be configured.

The detailed configuration schema is deferred.

---

## 5. Fast-start mode

Fast start is a separate compile/configuration flag controlling bootstrap and initialization overhead.

It is deliberately independent of the security levels applied to application code:

- `secure` and `max` continue to control VM 1/VM 2 application-code protection.
- Fast start changes only the initial bootstrap/initialization path.
- It may skip or simplify selected bootstrap VM stages and reduce server round trips.
- It uses a separate, hardcoded bootstrap profile.
- Users cannot individually configure bootstrap VM protections or stages.
- Fast start may be combined with any application security level.
- If the global application security level is `secure` or higher, the compiler should emit a warning that bootstrap initialization is using the reduced fast-start profile.

Fast start is a trade-off in startup protection and latency, not a general reduction of application-code security.

---

## 6. Generated VM and instruction architecture

This is the central protection mechanism.

### 6.1 Semantically generated instructions

The instruction set is not a fixed ISA with randomized opcode numbers.

Instead:

- The server supplies constraints describing valid instruction behavior.
- A constraint-based generator creates the instruction semantics themselves.
- The program representation and the instruction semantics are generated together to satisfy the intended computation.
- Instructions interact through indirect state changes and side effects.
- An instruction need not correspond to a recognizable operation such as `ADD`, `LOAD`, or `JUMP`.
- The useful computation may emerge from the composition of many generated instruction behaviors.

The result is a program-specific or session-specific execution language rather than a stable, reusable VM ISA. A client should not receive a complete conventional plaintext representation of the original program; protected material is encrypted in storage/transport and decrypted only as required by its execution domain. Any plaintext needed for actual execution may still be observable to a sufficiently capable attacker controlling that domain.

### 6.2 Program representation

The generated program is flattened into a large state-machine-like execution structure, conceptually similar to a massive switch/case state machine rather than a conventional function-oriented bytecode program.

The generator may produce:

- Randomized state transitions.
- Indirect data dependencies.
- Side-effect-dependent instruction sequences.
- Random constants and intermediate values.
- Instructions that contribute only through later state changes.
- Semantically irrelevant instructions.
- Operations whose relevance depends on execution history.
- Different control-flow graphs for equivalent source programs.

The generator is not required to remove every useless instruction. The compiler must still know which generated behavior is required for correctness, but the resulting artifact need not expose that distinction.

### 6.3 Constraint generation and correctness

Constraint programming is the intended foundation for generating instruction semantics and composing them into programs.

The generator must guarantee that generated programs implement the source program's required semantics. Randomness is allowed in the implementation, not in the required outcome.

A reference execution path and semantic validation machinery should be available during development. Generated implementations should be tested against reference behavior across many seeds and target configurations.

### 6.4 VM layering

The intended application-code split is approximately:

- **VM 1:** 75% of functionality, generally the less-sensitive code.
- **VM 2:** 25% of functionality, containing the most sensitive code.

The second layer is fetched and provisioned from within the first-level execution path. Its instructions are encrypted, and the relevant decryption material is held within the first VM's protected state as far as the design permits.

The purpose is to make obtaining the sensitive second-level material depend on first understanding or observing the first VM.

### 6.5 Generated code diversity

Production generation should vary:

- Instruction semantics.
- State representation.
- Control-flow structure.
- Instruction dependencies.
- Constants and intermediate calculations.
- Memory layout.
- VM implementation details.
- Scheduling choices where semantics permit.

Offline artifacts keep their generated VM and instruction semantics fixed across launches. A newly generated/downloaded offline artifact can be entirely different.

Online execution can receive fresh generated VM implementations and code across sessions or provisioning epochs.

---

## 7. Memory and data representation

Memory representation is deliberately non-conventional and may be expensive.

Potential techniques include:

- Randomized placement of individual bytes or fragments.
- Strings represented as lists of pointers rather than contiguous byte arrays.
- Mixed direct, indirect, and multiply-indirect references.
- Randomized object layouts.
- Different representations for the same logical type.
- Runtime relocation or reshaping of data.
- Fragmentation and indirection applied at different granularities.
- Data representations that are difficult to identify from raw memory alone.

A normal string search should not reliably locate a contiguous plaintext string. The same general approach may apply to other data types.

The design intentionally accepts substantial cache, TLB, allocation, and memory-management overhead where it increases analysis cost. Performance levels control how extensively these transformations are applied.

Memory-layout information is treated as protected data. Native code cannot directly inspect VM memory; values must cross an explicit VM-to-native argument boundary.

---

## 8. Logic unfolding and concurrency

### 8.1 Logic unfolding

The compiler can convert source-level control flow into state-machine-like execution:

- Branches become indirect state transitions.
- Conditions influence several state variables.
- Work may be distributed across unrelated-looking transitions.
- Intermediate state can carry dependencies into later operations.
- Multiple equivalent execution graphs may implement the same source behavior.

### 8.2 Compiler and runtime scheduler

The compiler and runtime scheduler work together.

The compiler performs:

- Call and dependency analysis.
- Data-flow and side-effect analysis.
- Identification of independently executable operations.
- Concurrency planning.
- Network-prefetch planning.
- Scheduling hints and safe reordering opportunities.

The runtime scheduler performs:

- Dynamic selection among currently runnable operations.
- Randomized ordering where dependencies permit.
- Online scheduling decisions influenced by server-provided state.
- Background network operations.
- Runtime adaptation to available cores and resource constraints.

The language supports both explicit concurrency primitives and compiler-inferred parallelism. Developer-provided concurrency hints may guide the compiler.

### 8.3 Semantic invariant

The goal is not to preserve the original instruction order or exact execution trace. The goal is to preserve the program's intended result and externally required effects.

- Required output and application-level outcomes must be achieved.
- System calls and external operations should remain semantically equivalent to what the program requires.
- Their order and timing may vary where dependencies and the program's contract allow it.
- Intermediate return values and internal function results need not be identical when they are not part of the externally specified contract.
- Explicitly nondeterministic operations such as `random()` are supported as language features and remain nondeterministic by design.
- Operations with order-dependent external effects must retain the necessary ordering.

The compiler must not introduce uncontrolled data races or undefined behavior merely to create scheduling noise. Concurrency should use defined dependencies and synchronization while still allowing varied execution schedules.

### 8.4 Randomized scheduling and distractions

The scheduler may execute an unrelated-but-independent operation before another operation simply because it is runnable. It may also distribute work across threads and overlap it with network requests.

Online server state can influence these choices. Offline mode uses locally generated scheduling randomness, fixed to deterministic values in debug mode where possible.

---

## 9. Native execution

Native code is treated as attacker-controlled and is always a security risk.

### 9.1 Placement and boundaries

- VM code may call native functions.
- Native code cannot directly access VM memory.
- Arguments are copied or marshalled through compiler-generated boundary interfaces.
- Native return values are untrusted and assumed to be potentially manipulated.
- Native execution is below `none` in the security ordering.
- `none`-level data may cross into native execution; the one-level warning is suppressed because the source level is at or below `fast`. Higher-level data is subject to the normal downgrade rules and will generally be rejected when the drop is two or more levels.
- Native computations are pure: they do not perform externally observable side effects. External side effects belong in protected VM code.

### 9.2 Verification

A verifier receives the native result and returns a boolean:

```python
def verify(result) -> bool:
    ...
```

- Developer-provided native implementations require developer-provided verification when their results are relied upon by protected code.
- For compiler-generated native operations, the compiler may generate the verifier when it knows the operation and can verify it efficiently.
- Verification runs inside the protected execution environment.
- `true` accepts the result.
- `false` triggers tamper detection.
- In online mode, the event is reported to the server and results in server-side enforcement against the associated binary/device, including a ban under the defined policy.
- In offline mode, the local persistent tamper mechanism is triggered.

The preferred use case is expensive computation that can run quickly in native code and be verified more cheaply inside the VM than recomputing it entirely in protected execution. Native code may also be used for explicitly low-security or distraction-oriented work, but it remains untrusted and cannot become a security boundary.

---

## 10. TEE and hardware-backed execution

### 10.1 Required security property

A TEE annotation is intended to protect code and data against a malicious host OS and hypervisor, not merely against other code in the same application process.

A provider must meet that trust requirement for a scope to be considered successfully placed in a required TEE. A weaker provider must not silently satisfy the requirement.

### 10.2 Platform-specific providers

TEE implementation is platform-specific rather than forced into one fictitious universal mechanism. Potential provider families include:

- Windows application-enclave technologies where their trust guarantees meet the requirement.
- Intel SGX where supported and appropriate.
- Intel TDX confidential VMs.
- AMD SEV-SNP confidential VMs.
- ARM CCA Realms.

These technologies have different execution granularity and operational requirements. TDX and SEV-SNP generally protect a confidential VM; they are not interchangeable with a per-function enclave. ARM CCA requires appropriate ARM hardware and supporting firmware/software. The compiler/runtime must model provider capabilities explicitly.

### 10.3 Isolation-domain construction

The compiler groups code into TEE isolation domains based on:

- Shared protected state.
- Data dependencies.
- Calls between protected scopes.
- Hardware resource limits.
- Provider-specific execution granularity.

The compiler may merge separate TEE scopes when the hardware cannot support the desired number of independent domains or when grouping reduces expensive boundary crossings.

TEE code cannot directly access arbitrary outside variables. Shared data must be explicitly placed within the same domain or passed through an authorized boundary interface.

### 10.4 Capability discovery and failure

The earliest client bootstrap code determines available platform and security capabilities.

Online mode:

1. The client collects hardware and platform capability information.
2. It supplies the information alongside HWID and fresh attestation evidence.
3. The server validates security-relevant claims.
4. If a required TEE or hardware capability is unavailable or untrusted, the server returns an error intended for display to the user.
5. No protected VM or secure application code is provisioned or executed after a failed requirement check.

Offline mode performs the equivalent required local capability checks before protected execution. It does not contact a server.

### 10.5 Hardware-specific compilation

The generator may use all useful target information, including CPU model and extensions, core topology, cache sizes, memory capacity, OS/ABI, TPM features, TEE provider capabilities, and relevant firmware/security measurements.

Performance information may guide optimization. Security-critical capabilities must be independently validated through appropriate attestation and provider evidence rather than trusted solely because the client reports them.

The developer may declare minimum hardware requirements in configuration. Security requirements enforced by the compiler cannot be weakened through configuration.

---

## 11. TPM, device identity, and attestation

### 11.1 Distinct responsibilities

- **HWID:** A device-identification and risk-correlation signal. Small hardware changes may be tolerated according to server policy.
- **TPM 2.0:** Hardware-backed device credentials, protected secrets, persistent state, and measured-platform evidence.
- **TEE attestation:** Evidence that a particular confidential execution environment/provider is genuine and running the expected measurement.
- **Measured execution:** Runtime/provider-specific integrity evidence beyond merely identifying the physical device.

An HWID is not itself a cryptographic secret. TPM attestation should use device-backed keys and fresh server challenges. The server can compare the expected TPM identity and platform measurements associated with a device, while allowing policy-defined minor HWID changes.

### 11.2 Attestation stages

Attestation is performed during bootstrap at the required VM stages and periodically during online execution.

The purpose of repeated initialization attestation is to detect tampering before later execution material is released. Runtime attestation and integrity checks add friction against modifications during execution.

Repeated attestation does not make bypass impossible; it creates additional independent checkpoints and evidence for server policy.

### 11.3 Timing and anti-analysis checks

Runtime checks may include:

- Debugger detection.
- Suspicious kernel modules or instrumentation.
- VM and emulator detection.
- HWID consistency checks.
- Execution-time measurements.
- Hardware performance information where available.
- TEE measurements and attestation.
- Runtime integrity checks.

A timing deviation such as an operation taking 100 times longer than its measured worst-case equivalent is a strong suspicious signal. Timing must be calibrated for the target machine and account for normal system noise. It is not mathematical proof of a breakpoint by itself.

The client collects relevant evidence; the server makes online enforcement decisions. Offline builds apply local policy.

### 11.4 Enforcement

Online server policy may:

- Reject a session.
- Refuse further VM/code/key provisioning.
- Revoke a binary registration.
- Mark a TPM/HWID identity as banned.
- Apply IP-based restrictions or risk signals.

IP addresses are not reliable device identities and may be shared. They should be correlated with other evidence rather than treated as conclusive proof on their own.

---

## 12. Key generation and encrypted provisioning

### 12.1 Generated key computation

The server can generate a computation consisting of randomized instructions and constants. The client executes that computation inside its VM; the server can execute the same generated computation independently and obtain the corresponding result.

The result can be used as symmetric key material for the associated encrypted VM/code payloads.

The intended reverse-engineering barrier is that recovering the key requires understanding or observing the generated VM computation rather than simply locating a plaintext key in the shipped artifact.

### 12.2 Cryptographic distinction

The generated computation is an obfuscation and key-provisioning mechanism, not a substitute for cryptographic key exchange or authenticated encryption. If all code, constants, and inputs are observable to an attacker, the computation alone cannot guarantee secrecy.

Where actual cryptographic confidentiality and authenticity are required, generated computations must be combined with appropriate secret inputs or hardware-protected material, and payloads must use authenticated encryption. The server/client protocol must bind keys and payloads to the device, execution session, and generation epoch.

### 12.3 Key lifetime

- Keys are scoped to a generated VM, payload, session, or execution epoch.
- Online keys rotate with newly provisioned execution material and between runs as appropriate.
- Offline keys derive from the device's persistent TPM-protected provisioning state and the artifact's generated material.
- Decryption should occur inside the VM/TEE that consumes the material whenever possible.
- Plaintext instruction material should not be retained longer or more broadly than required.

### 12.4 Encrypted communication

Server communications use authenticated encryption and distinct purpose-specific key material where appropriate. Generated key computations add VM-specific obfuscation; they do not replace transport security.

---

## 13. Bootstrap and VM lifecycle

The online bootstrap is deliberately multi-stage. The exact byte-level protocol and provider-specific mechanics remain implementation work, but the intended sequence is:

### 13.1 Shipped client

The distributed executable initially contains:

- Minimal code that contacts the server and loads the returned execution material.
- Initial bootstrap/provisioning logic.
- The necessary initial cryptographic and platform integration code.

It does not contain the private compiler or VM generator.

### 13.2 Initial VM stages

1. **Initial bootstrap / VM 1:** The client contacts the server and receives first-layer VM code, an instruction set, and encrypted generated code.
2. **Nested VM 2:** VM 1 requests further code using session-specific encrypted communication. VM 2 performs TPM attestation and provides HWID/identity evidence. The server checks authorization and bans before releasing the next material.
3. **Bootstrap VM 3:** A further attestation occurs. The server provides another generated VM/code stage. The resulting VM is run on the host rather than inside the previous VM layers. Earlier bootstrap VMs are then discarded.
4. **First-level application VM 4:** The long-lived first-level execution VM is initialized. It runs approximately 75% of application functionality and performs required attestation. It requests the second-level VM as needed.
5. **Second-level application VM 5:** The sensitive second-level environment performs its own required attestation and obtains the actual highly protected code. It runs approximately 25% of the most sensitive functionality.

This sequence distinguishes temporary bootstrap VMs from the two application execution levels. Fast-start mode may use a separate hardcoded reduced bootstrap path, but it does not silently change the application-level security profile.

### 13.3 Runtime replacement

The server may replace or mutate code that is currently part of execution. Replacement must be authenticated and tied to a new generation/epoch. State transfer must be validated, and old VM instances/material must be retired after successful replacement.

The runtime periodically performs, where applicable:

- Execution-time checks.
- Measured-execution checks.
- TPM/TEE attestation.
- Code mutation or replacement.
- Background requests for keys or encrypted code fragments.
- Server verification and authorization checks.
- Additional integrity and anti-analysis checks.

### 13.4 Bootstrap hardening

Bootstrap security profiles are hardcoded compiler/runtime profiles. Ordinary user configuration cannot weaken individual bootstrap stages. Fast start selects a separate predefined bootstrap profile rather than exposing arbitrary per-stage protection knobs.

---

## 14. Runtime network scheduling

Network activity is one of the most expensive operations and should be offloaded from the critical execution path whenever possible.

### 14.1 Scheduling policy

- The compiler predicts likely future dependencies.
- The runtime issues requests early enough to avoid stalls, but not so early that it needlessly exposes large amounts of future material.
- Requests run in background threads/tasks whenever possible.
- If required material is not ready, the runtime executes other independent work.
- It waits only when no useful independent work remains and the material is required to proceed.
- Payloads should remain relatively small.
- Network requests should not occur constantly without need.

### 14.2 Request camouflage

The runtime may mix legitimate requests with speculative or decoy requests as part of the generated irregular execution behavior. This should not create excessive bandwidth use or unnecessary server load.

### 14.3 Availability

Online execution requires the server. If a required request cannot complete or authorization is lost, the runtime cannot switch to offline behavior. It must wait within the defined failure policy or terminate safely.

---

## 15. Native/VM/TEE boundary rules

All transitions between execution domains must be explicit and compiler-generated.

| Source | Destination | Rule |
|---|---|---|
| VM 1 | Native | Allowed under downgrade rules; arguments are copied/marshalled; result is untrusted and verified where required |
| VM 1 | VM 2 | Protected boundary; provisioned/authorized by the runtime |
| VM | TEE | Explicit boundary interface; data access restricted to the TEE domain |
| TEE | Outside TEE | Explicit return/output; normal downgrade rules apply |
| Native | VM | Result crosses as untrusted data and must be verified before trusted use |
| Native | VM memory | Direct access prohibited |

The compiler should minimize boundary crossings because they are expensive and expose data interfaces.

---

## 16. Binary generation and distribution

### 16.1 Unique artifacts

Every production download receives a unique generated binary. No exact generated artifact is distributed twice.

The distribution service maintains a pool of `N` prepared artifacts:

1. A download request consumes one unused artifact.
2. The download is recorded in the server database.
3. A background task generates a replacement artifact.
4. The pool is replenished toward its configured size.

The exact pool implementation and generation scheduling are implementation details.

### 16.2 Online binary registration

A download creates a pending record. Running the binary registers it to the machine.

- Only one binary is registered per machine.
- Registering a replacement invalidates the previously registered binary.
- The executable self-installs into its configured location.
- The old installed binary should be replaced so ordinary users do not retain multiple active copies.
- Server-side registration and local installation state must agree before protected execution begins.

### 16.3 Offline download records

Offline artifacts are still counted by the distribution service at download time, but the service cannot observe their later execution.

Available metadata may include request timestamps, IP addresses, user agents, and artifact generation IDs. The service may rate-limit excessive downloads and look for suspicious patterns across artifact requests. These signals do not prove that a downloaded offline artifact was executed.

### 16.4 Machine-specific generation

The server may generate binaries using machine information supplied during the download/initialization process. Performance characteristics may guide optimization. Security-sensitive identity and capability claims must be attested before they are trusted.

---

## 17. Self-installation and persistent TPM state

### 17.1 Installation path

The executable installs itself into a path specified by configuration or the platform installer.

- First launch installs to that location.
- Later launches enforce the expected location.
- Moving the installation requires the defined repair/reinstall path.
- Path enforcement is supplementary; it is not a replacement for signature, integrity, or TPM checks.

### 17.2 Offline first-launch provisioning

On first launch, an offline executable:

1. Performs local platform and required TEE capability checks.
2. Generates the required device/application-specific secret material.
3. Protects that material using TPM 2.0.
4. Retains only the TPM-protected form needed for subsequent launches.
5. Removes the key-generation code from the installed executable as a best-effort hardening step.
6. Uses the protected state to derive/recover artifact-specific runtime keys on later launches.

The TPM should hold or protect the secret through hardware-backed key objects/sealing. TPM capacity and API limitations mean the implementation may keep authenticated metadata outside TPM storage while binding it cryptographically to TPM-protected state. The persistent security state must survive deletion of the executable.

Self-erasure only removes the installed copy. It cannot revoke a copy made before first launch, a filesystem snapshot, or a separately captured process image. Unique generated downloads and TPM-bound use make such copies less reusable, but self-erasure is not a cryptographic guarantee.

### 17.3 Persistent application history

Maintain one application-specific persistent state record protected by the TPM. It tracks distinct binary generations that have been launched, installation history, and tamper status.

- First execution of a distinct binary generation ID increments the history.
- Repeated launches of the same generation do not increment it.
- History entries expire individually after 30 days.
- Ten or more distinct binary generations within the rolling 30-day window cause refusal to run.
- A tamper flag disables automatic decay and remains persistent.
- The history survives executable deletion and ordinary reinstallation.

TPM NV storage is limited. The implementation may store compact counters, roots, flags, and authentication keys in the TPM while keeping a larger authenticated history record in protected persistent OS storage. Deleting the executable must not delete the authoritative state.

### 17.4 Reset certificate

A publisher-signed, application-specific reset certificate can authorize clearing or reinitializing the application's persistent TPM-protected state.

The reset mechanism must not require clearing the entire system TPM. A global TPM clear can destroy unrelated credentials and keys and is not an acceptable ordinary application recovery procedure.

A permanent tamper marker does not decay automatically. Clearing it requires the application-specific recovery process. Online server bans remain independently enforced by the server.

---

## 18. Debug builds and reproducibility

Debug builds are a deliberate exception to production diversity.

- Generation seeds are set to zero wherever controllable.
- Compiler transformations and VM generation become reproducible for identical inputs and tool versions.
- Runtime PRNGs use deterministic seeds where possible.
- External OS entropy may be captured/replayed when exact reproduction is needed.
- Debug output filenames must always end in `_DEBUG`.
- An output-name option such as `-o` cannot remove or override the `_DEBUG` suffix.
- Debug artifacts must not be accidentally named as production artifacts.

Production builds must use fresh generation randomness, including for offline artifacts.

The server can reproduce equivalent generated VM material from saved generation inputs when those inputs are retained. Exact runtime traces are not guaranteed where execution depends on OS randomness, system scheduling, or other external nondeterminism.

---

## 19. AI-oriented analysis distraction

Two optional switches are planned:

1. **AI distraction:** Adds unused strings intended to confuse or trip automated AI analysis systems.
2. **Misleading strings:** Adds unusual but harmless string constants and misleading textual artifacts, primarily for experimentation or amusement.

These are not security boundaries and should not be relied upon for confidentiality or integrity. They may cause false positives in automated scanners and are optional.

No separate decoy-function system is required. The flattened state machine, generated side effects, and naturally generated irrelevant instructions already create substantial structural noise. Additional fake functions would increase binary size and online payload usage without a clear benefit.

---

## 20. Failure handling and enforcement

### 20.1 Online failures

- Server unavailable when required: execution cannot proceed.
- Required TEE unavailable: server returns a user-visible error before protected code is issued/executed.
- Failed attestation: no further protected material is released.
- Invalid native result: report tamper evidence and apply server policy.
- Detected tampering: server may revoke the binary and ban the associated device identity; IP restrictions may supplement other evidence.
- Invalid or stale generation epoch: reject the material.

### 20.2 Offline failures

- Required TEE unavailable: fail locally before protected code executes.
- Invalid TPM-protected state: refuse execution or use the defined recovery flow.
- Invalid native result: persist the application-specific tamper marker and terminate.
- Persistent tamper marker: refuse subsequent execution until an authorized reset certificate is presented.
- No server fallback or remote recovery is assumed.

### 20.3 Safe code mutation

Runtime code replacement must be authenticated, versioned, and state-compatible. An update should be prepared and validated before activation. Old epochs and VM instances should be invalidated only after the new execution state is safely established, unless an immediate revocation requires termination.

---

## 21. Performance expectations

The language deliberately prioritizes reverse-engineering resistance over raw speed in protected regions. Some protection profiles may approach interpreted-language performance or worse.

Expected costs include:

- High instruction counts.
- Indirect memory access.
- Poor cache locality.
- TLB pressure and fragmentation.
- VM dispatch and state-machine overhead.
- TEE boundary crossings.
- Attestation and provisioning latency.
- Network waits in online mode.
- Additional synchronization and scheduling overhead.

The security profile system controls the amount of optional protection. The compiler should still optimize where optimizations do not weaken mandatory security properties or expose stable patterns.

Fast start controls bootstrap latency separately from application-code security levels.

---

## 22. Compiler responsibilities summary

The compiler is expected to perform or coordinate:

- Frontend-independent semantic analysis.
- Security-level resolution and downgrade diagnostics.
- Hardware requirement validation.
- Native/VM/TEE placement.
- TEE isolation-domain grouping.
- Call, data-flow, and side-effect analysis.
- Logic unfolding and state-machine generation.
- Constraint-based instruction and VM generation.
- Randomized memory-layout generation.
- Concurrency and dependency planning.
- Asynchronous network-prefetch planning.
- Native verifier generation where possible.
- Platform-specific native compilation through LLVM.
- Fast-start bootstrap profile selection.
- Debug seed and output-name enforcement.
- Artifact packaging and generation metadata.

The compiler should absorb as much complexity as possible so developers do not need to configure low-level protection machinery manually.

---

## 23. Deliberately deferred work

The following are not architectural omissions; they are intentionally left for later design/implementation work:

- Exact frontend syntax and grammar.
- Common compiler IR and its type/effect system.
- Exact configuration file format and every feature parameter.
- Constraint language and solver implementation.
- Formal proof strategy for generated-program equivalence.
- Exact VM instruction-generation algorithms.
- Platform-specific TEE provider implementations and capability matrices.
- Exact TPM key-object, sealing, and application-state storage layout.
- Wire protocol and cryptographic message formats.
- Server database schema and artifact-pool implementation.
- Exact timing thresholds and anti-analysis scoring.
- Detailed native verifier type/interface syntax.

These should be designed as separate technical specifications after the frontend and IR are defined.

---

## 24. Non-negotiable invariants

1. The compiler and VM generator are not shipped with ordinary application binaries.
2. Online and offline execution are mutually exclusive; online has no offline fallback.
3. Offline execution works without a network connection on first launch.
4. TEE requirements cannot be weakened by ordinary configuration.
5. A required TEE must meet the host-OS/hypervisor threat model; weaker providers cannot silently satisfy it.
6. Native code is always treated as untrusted and cannot directly access VM memory.
7. Native results are untrusted until verified where required.
8. Security downgrades are diagnosed according to the fixed compiler rules.
9. The compiler preserves the program's required observable outcome while allowing internal execution to vary.
10. Generated instruction semantics are genuinely generated, not merely renumbered.
11. Offline instruction semantics are fixed per artifact; new artifacts receive new generated implementations.
12. Online generated material is session/epoch-bound and can be replaced or revoked.
13. Bootstrap security profiles are hardcoded; fast start selects a separate predefined profile.
14. TPM recovery is application-specific and must not require clearing the entire system TPM.
15. Debug builds are deterministic where possible and always retain the `_DEBUG` filename suffix.
16. Security-related invariants remain in the compiler/runtime, not in user-editable configuration.

---

**End of architecture draft.**
