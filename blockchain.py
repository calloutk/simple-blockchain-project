import hashlib
import json
from time import time
from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError


class Wallet:
    def __init__(self, name):
        self.name = name
        self.private_key = SigningKey.generate(curve=SECP256k1)
        self.address = self.private_key.get_verifying_key().to_string().hex()

    def sign(self, message):
        return self.private_key.sign(message.encode()).hex()


def tx_message(sender, receiver, amount):
    return f"{sender}->{receiver}:{amount}"


def verify_signature(sender, receiver, amount, signature):
    try:
        public_key = VerifyingKey.from_string(bytes.fromhex(sender), curve=SECP256k1)
        return public_key.verify(
            bytes.fromhex(signature),
            tx_message(sender, receiver, amount).encode()
        )
    except (BadSignatureError, ValueError, TypeError):
        return False


class Block:
    def __init__(self, index, data, previous_hash):
        self.index = index
        self.timestamp = time()
        self.data = data
        self.previous_hash = previous_hash
        self.nonce = 0
        self.hash = self.compute_hash()

    def compute_hash(self):
        block_contents = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha256(block_contents.encode()).hexdigest()

    def mine_block(self, difficulty):
        target = "0" * difficulty
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.compute_hash()


class Blockchain:
    def __init__(self, genesis_address, difficulty=4, mining_reward=10):
        self.difficulty = difficulty
        self.mining_reward = mining_reward
        self.chain = []
        self.pending_transactions = []
        self.create_genesis_block(genesis_address)

    def create_genesis_block(self, genesis_address):
        initial_coins = [{"sender": "NETWORK", "receiver": genesis_address,
                          "amount": 100, "signature": None}]
        genesis = Block(0, initial_coins, "0")
        genesis.mine_block(self.difficulty)
        self.chain.append(genesis)

    def get_latest_block(self):
        return self.chain[-1]

    def get_balance(self, address, include_pending=False):
        balance = 0
        blocks_data = [block.data for block in self.chain]
        if include_pending:
            blocks_data.append(self.pending_transactions)
        for data in blocks_data:
            for tx in data:
                if tx["receiver"] == address:
                    balance += tx["amount"]
                if tx["sender"] == address:
                    balance -= tx["amount"]
        return balance

    def add_transaction(self, sender, receiver, amount, signature):
        if amount <= 0:
            print("Rejected: amount must be positive")
            return False
        if not verify_signature(sender, receiver, amount, signature):
            print("Rejected: invalid signature")
            return False
        if self.get_balance(sender, include_pending=True) < amount:
            print("Rejected: insufficient funds")
            return False
        self.pending_transactions.append({
            "sender": sender, "receiver": receiver,
            "amount": amount, "signature": signature
        })
        return True

    def mine_pending_transactions(self, miner_address):
        if not self.pending_transactions:
            print("No pending transactions to mine")
            return

        reward_tx = {"sender": "NETWORK", "receiver": miner_address,
                     "amount": self.mining_reward, "signature": None}

        previous_block = self.get_latest_block()
        new_block = Block(
            index=previous_block.index + 1,
            data=self.pending_transactions + [reward_tx],
            previous_hash=previous_block.hash
        )
        new_block.mine_block(self.difficulty)
        self.chain.append(new_block)
        self.pending_transactions = []
        print(f"Block {new_block.index} mined")

    def is_chain_valid(self):
        target = "0" * self.difficulty
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.hash != current.compute_hash():
                print(f"Block {current.index} has been tampered with (hash mismatch)")
                return False

            if current.previous_hash != previous.hash:
                print(f"Block {current.index} is not linked to Block {previous.index}")
                return False

            if not current.hash.startswith(target):
                print(f"Block {current.index} was not properly mined")
                return False

            for tx in current.data:
                if tx["sender"] != "NETWORK" and not verify_signature(
                        tx["sender"], tx["receiver"], tx["amount"], tx["signature"]):
                    print(f"Block {current.index} contains a forged transaction")
                    return False

        return True


def send(chain, from_wallet, to_wallet, amount):
    signature = from_wallet.sign(tx_message(from_wallet.address, to_wallet.address, amount))
    return chain.add_transaction(from_wallet.address, to_wallet.address, amount, signature)


khushi = Wallet("Khushi")
riya = Wallet("Riya")
aman = Wallet("Aman")

my_chain = Blockchain(genesis_address=khushi.address)

send(my_chain, khushi, riya, 50)
send(my_chain, riya, aman, 20)
my_chain.mine_pending_transactions(aman.address)

send(my_chain, aman, khushi, 5)
my_chain.mine_pending_transactions(riya.address)

# Forgery attempt: Aman claims Khushi is the sender, but signs with HIS key
fake_signature = aman.sign(tx_message(khushi.address, aman.address, 30))
my_chain.add_transaction(khushi.address, aman.address, 30, fake_signature)

# Overspend attempt (properly signed, but Aman doesn't have 1000)
send(my_chain, aman, riya, 1000)

print()
total = 0
for w in [khushi, riya, aman]:
    balance = my_chain.get_balance(w.address)
    total += balance
    print(f"{w.name}'s balance: {balance}")
print(f"Total coins in existence: {total}")

print("\nValid before tampering?", my_chain.is_chain_valid())

my_chain.chain[1].data[0]["amount"] = 5000
print("Valid after tampering?", my_chain.is_chain_valid())