# HoneySOC Visualisation

Figures 1-3 from the paper *"HoneySOC: An Agentic Post-Quantum Telemetry Integrity Framework for Secure Critical Infrastructure"*.

## Figure 1: HoneySOC system architecture
High-level architecture with a three-layer design: Ingestion Layer (honeypot sources publishing to Redis), Cryptographic Layer (SHA-256 hash chain and ML-DSA-44 batch signature) and Verification Layer (chain verification, signature verification and SOC alerting).

![Figure 1](fig1_system_architecture.png)

## Figure 2: Complete methodology workflow
(1) Log ingestion from honeypot agentic AI sensors into Redis Streams; (2) SHA-256 hash chain linking each entry to its predecessor; (3) ML-DSA-44 batch signing for post-quantum integrity; (4) verification, tamper detection and SOC alerting.

![Figure 2](fig2_methodology_workflow.png)

## Figure 3: Batch signing with ML-DSA-44 (NIST FIPS 204)
Hash chain entries are combined into a batch root `H = SHA-256(Hash_1 || ... || Hash_n)`, which is signed with ML-DSA-44: `sigma = Sign(H, sk)`. With batch size 500 the pipeline reaches 107,215 events/sec, about a 25.14% throughput reduction relative to the SHA-256 baseline.

![Figure 3](fig3_batch_signing_ml_dsa_44.png)
