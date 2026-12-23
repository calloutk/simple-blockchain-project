# Simple Blockchain in Python

A blockchain built from scratch in Python to learn how blockchains actually work.

## Features
- **Blocks and hashing**: each block is fingerprinted with SHA-256
- **Chain validation**: detects any tampering with past blocks
- **Proof-of-work**: adjustable mining difficulty
- **Transactions**: pending pool, balances worked out from chain history
- **Mining rewards**: new coins are created when a block is mined
- **Digital signatures**: ECDSA (secp256k1), so only the owner can spend their coins
- **Consensus**: longest valid chain rule, with rejection of tampered chains
- **Replay protection**: per-sender sequence numbers stop reused transactions

## How to run
```
pip install ecdsa
python blockchain.py
```

## Limitations
This is a learning project. Nodes are simulated inside one script (no real networking), and keys are not stored securely.