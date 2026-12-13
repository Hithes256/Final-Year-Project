# STANDARD vs PQC encryption benchmark

Hardware: AMD64 Family 25 Model 116 Stepping 1, AuthenticAMD · 16 CPU · Python 3.12.5 · cryptography 50.0.2

Real `seal_document` / `open_document` code paths; disk writes with fsync included; warm-up discarded; times in ms (mean ± std over n runs).

## Time per document

| size | protection | seal total | of which crypto | of which disk write | open (verify+decrypt) | n |
|---|---|---|---|---|---|---|
| 0.1 MB | STANDARD | 6.91 ± 1.30 | 0.10 | 6.47 | 25.75 ± 19.20 | 30 |
| 0.1 MB | PQC | 8.39 ± 1.47 | 1.43 | 6.35 | 23.08 ± 5.81 | 30 |
| 0.5 MB | STANDARD | 6.94 ± 0.85 | 0.13 | 6.31 | 18.59 ± 2.45 | 30 |
| 0.5 MB | PQC | 8.44 ± 1.26 | 1.48 | 6.22 | 19.45 ± 1.93 | 30 |
| 1.0 MB | STANDARD | 7.77 ± 0.96 | 0.37 | 6.55 | 18.78 ± 2.27 | 30 |
| 1.0 MB | PQC | 9.49 ± 1.24 | 1.68 | 6.71 | 19.88 ± 2.24 | 30 |
| 5.0 MB | STANDARD | 19.54 ± 2.74 | 1.30 | 14.97 | 24.54 ± 2.28 | 10 |
| 5.0 MB | PQC | 18.22 ± 3.51 | 2.81 | 11.92 | 25.07 ± 1.74 | 10 |
| 20.0 MB | STANDARD | 46.49 ± 4.69 | 4.52 | 29.16 | 41.48 ± 1.85 | 10 |
| 20.0 MB | PQC | 53.08 ± 9.17 | 6.64 | 33.77 | 41.82 ± 2.24 | 10 |

## PQC overhead relative to STANDARD

| size | extra seal time (ms) | seal ratio | extra open time (ms) | extra crypto-only (ms) | extra stored bytes | extra stored % of plaintext |
|---|---|---|---|---|---|---|
| 0.1 MB | +1.48 | 1.21× | -2.66 | +1.33 | 6,380 | 6.084% |
| 0.5 MB | +1.50 | 1.22× | +0.86 | +1.35 | 6,380 | 1.217% |
| 1.0 MB | +1.72 | 1.22× | +1.10 | +1.31 | 6,380 | 0.608% |
| 5.0 MB | -1.32 | 0.93× | +0.52 | +1.51 | 6,380 | 0.122% |
| 20.0 MB | +6.60 | 1.14× | +0.34 | +2.12 | 6,380 | 0.030% |

## Storage

| size | protection | ciphertext B | manifest B | total overhead B | overhead % |
|---|---|---|---|---|---|
| 0.1 MB | STANDARD | 104,873 | 556 | 572 | 0.546% |
| 0.1 MB | PQC | 104,873 | 6,936 | 6,952 | 6.630% |
| 0.5 MB | STANDARD | 524,304 | 556 | 572 | 0.109% |
| 0.5 MB | PQC | 524,304 | 6,936 | 6,952 | 1.326% |
| 1.0 MB | STANDARD | 1,048,592 | 558 | 574 | 0.055% |
| 1.0 MB | PQC | 1,048,592 | 6,938 | 6,954 | 0.663% |
| 5.0 MB | STANDARD | 5,242,896 | 558 | 574 | 0.011% |
| 5.0 MB | PQC | 5,242,896 | 6,938 | 6,954 | 0.133% |
| 20.0 MB | STANDARD | 20,971,536 | 560 | 576 | 0.003% |
| 20.0 MB | PQC | 20,971,536 | 6,940 | 6,956 | 0.033% |

## Primitive micro-benchmarks (ms per operation)

| operation | mean | std | p95 |
|---|---|---|---|
| ML-KEM-768 keygen | 0.166 | 0.036 | 0.241 |
| ML-KEM-768 encapsulate | 0.041 | 0.003 | 0.049 |
| ML-KEM-768 decapsulate | 0.071 | 0.028 | 0.166 |
| ML-DSA-65 keygen | 0.195 | 0.074 | 0.381 |
| ML-DSA-65 sign (1.2 KB manifest) | 0.949 | 0.692 | 2.326 |
| ML-DSA-65 verify | 0.171 | 0.014 | 0.197 |
| HKDF-SHA256 derive | 0.005 | 0.003 | 0.005 |
| AES-256-GCM encrypt 1 KB key-wrap | 0.002 | 0.002 | 0.002 |
| create_keystore (Argon2id + keygen) | 70.806 | 1.903 | 73.348 |
| unlock_keystore (Argon2id) | 66.653 | 2.958 | 69.886 |