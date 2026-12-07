# V14 evidence and trust model

The two V14 compiler paths emitted one byte-identical Keccak schedule. The original run produced two composite RISC Zero 3.1.0 receipts using the same private fixture and pinned guest. A fresh native verifier accepted each receipt for the primary delivery and rejected each against the alternate valid delivery. Their different measured runtimes are repeat-run observations on the same image.

| Release pin | Value |
| --- | --- |
| Guest image | `92dda4eb733a5a76f12ba0b73d9283181991eb5343fb4998097b9c9b15d1df29` |
| Composite verifier parameters | `845fdbd075885618df947dbd97d955440b1eb3b06cdd7146f1b87deed50a2023` |
| Public fixture SHA-256 | `d7399d6b2cb64135b1b2e174416179ba27d3e94fd1e3f49a4a3a3e03b1d5ae96` |
| Generic raw receipt SHA-256 | `7ff6105823a87ec5ebb5a20b956ef2205fc3dd87fe5c87c792c2ce899a81772f` |
| Grouped raw receipt SHA-256 | `ce316b9aef926cf01782e9312397b8a7b6c943af0938dde749ffda9304c2556e` |

The backend pins the fixture checksum before loading its signer keys, recipient key, or commitment parameters. Node verifies the ML-DSA-65 enrollment and approval and independently recomputes all 3,488 ML-KEM public preprocessing bytes. The literal journal is reconstructed from the authenticated approval, exact delivered capsule, key wrap, body, and preprocessed public data.

Node accepts only the two packaged receipts with matching raw hashes. After checking that pin, the backend reads the public journal from the known fixed receipt encoding and compares exact bytes. The verifier metadata is recorded as a release pin. The backend’s pin check and journal comparison depend on the separately archived native replay for the STARK validity claim.

```mermaid
flowchart TD
    I["Built-in delivery"] --> S["Verify enrollment and approval signatures"]
    S --> P["Recompute public key preprocessing"]
    P --> J["Reconstruct literal journal"]
    A["Archived receipt"] --> H["Check pinned SHA-256"]
    H --> R["Read literal journal"]
    J --> C{"Exact bytes match"}
    R --> C
    C --> M["Match or mismatch"]
    N["Recorded native STARK outcome"] --> M
```

The public API response keeps the live checks, pinned comparisons, and archived native result visible. A live SDK audit is a separate operation that uses ephemeral private witnesses. Quantum soundness and proof-transcript privacy for the exact research verifier remain open.
