# majorproject
# Design and Implementation of an Independent Checkpoint-Based Tamper Detection Framework for Electronic Voting Systems

## Authors

- Yendluri Chandana
- Viswanadham Venkata Sai Sruthi

Department of Cyber Security  
Saveetha Engineering College  
Chennai, India

## Abstract

Centralized electronic voting systems are vulnerable to unauthorized modification of stored ballot records, particularly when attackers possess privileged database access.

This project presents an independent checkpoint-based tamper detection framework combining SHA-256 hash-linked voting records with Ed25519-signed checkpoints.

The framework detects historical ledger manipulation without requiring blockchain infrastructure or distributed consensus.

The experimental evaluation considers seven tampering scenarios, 210 attack trials, and workloads ranging from 100 to 10,000 synthetic voting records.

## Objectives

- Improve voting ledger integrity.
- Detect unauthorized ballot modifications.
- Detect historical hash-chain recomputation.
- Detect unauthorized ledger truncation.
- Authenticate independently retained checkpoints.
- Evaluate computational performance and overhead.

## Technologies Used

- Python
- SHA-256
- Ed25519
- Cryptography
- Pandas
- Matplotlib
- Google Colaboratory

## System Architecture

The proposed framework consists of:

1. User Interaction Layer
2. Authentication and Access Control Module
3. Voting and Database Management Module
4. SHA-256 Hash-Linked Ledger Module
5. Independent Checkpoint Generation Module
6. Independent Witness and Storage Module
7. Integrity Verification Module
8. Audit Reporting Module

The current Python prototype evaluates the core cryptographic mechanism. The complete web application and independent witness deployment are proposed future implementation components.

## Installation

Install the required dependencies:

```bash
pip install cryptography pandas matplotlib
```

## Source Code

### 1. Import Required Libraries

```python
import hashlib
import json
import uuid
import random
import copy
import time
import statistics
import os
import pandas as pd
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from cryptography.exceptions import InvalidSignature

os.makedirs("results", exist_ok=True)
os.makedirs("figures", exist_ok=True)

GENESIS_HASH = "0" * 64
CHECKPOINT_INTERVAL = 10
ELECTION_ID = "ELECTION_001"
```

### 2. SHA-256 Hash Generation

```python
def serialize(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def generate_hash(data):
    return hashlib.sha256(
        serialize(data)
    ).hexdigest()


def calculate_record_hash(record):
    payload = {
        key: value
        for key, value in record.items()
        if key != "hash"
    }

    return generate_hash(payload)
```

### 3. Synthetic Ballot Generation

```python
def generate_ballots(number_of_votes):

    ballots = []

    for _ in range(number_of_votes):

        ballot = {
            "election_id": ELECTION_ID,
            "ballot_id": str(uuid.uuid4()),
            "candidate": random.choice(
                ["A", "B", "C"]
            )
        }

        ballots.append(ballot)

    return ballots
```

### 4. Independent Checkpoint Generation

```python
def create_checkpoint(ledger, private_key):

    payload = {
        "election_id": ELECTION_ID,
        "count": len(ledger),
        "latest_hash": ledger[-1]["hash"],
        "timestamp": time.time_ns()
    }

    signature = private_key.sign(
        serialize(payload)
    )

    return {
        "payload": payload,
        "signature": signature
    }
```

### 5. Voting Ledger Construction

```python
def build_ledger(
    ballots,
    private_key=None,
    interval=10
):

    ledger = []
    checkpoints = []
    checkpoint_times = []

    previous_hash = GENESIS_HASH

    for index, ballot in enumerate(
        ballots, start=1
    ):

        record = {
            **ballot,
            "sequence": index,
            "previous_hash": previous_hash
        }

        record["hash"] = calculate_record_hash(
            record
        )

        ledger.append(record)

        previous_hash = record["hash"]

        if (
            private_key is not None
            and index % interval == 0
        ):

            start = time.perf_counter()

            checkpoint = create_checkpoint(
                ledger,
                private_key
            )

            checkpoint_times.append(
                (time.perf_counter() - start)
                * 1000
            )

            checkpoints.append(checkpoint)

    if (
        private_key is not None
        and ledger
        and len(ledger) % interval != 0
    ):

        start = time.perf_counter()

        checkpoints.append(
            create_checkpoint(
                ledger,
                private_key
            )
        )

        checkpoint_times.append(
            (time.perf_counter() - start)
            * 1000
        )

    return ledger, checkpoints, checkpoint_times
```

### 6. Conventional Hash-Chain Verification

```python
def verify_hash_chain(ledger):

    previous_hash = GENESIS_HASH

    for index, record in enumerate(
        ledger, start=1
    ):

        if record["sequence"] != index:
            return False

        if record["election_id"] != ELECTION_ID:
            return False

        if record["previous_hash"] != previous_hash:
            return False

        expected_hash = calculate_record_hash(
            record
        )

        if record["hash"] != expected_hash:
            return False

        previous_hash = record["hash"]

    return True
```

### 7. Proposed Checkpoint-Based Verification

```python
def verify_checkpoints(
    ledger,
    checkpoints,
    public_key,
    interval=10
):

    if not verify_hash_chain(ledger):
        return False

    expected_counts = list(
        range(
            interval,
            len(ledger) + 1,
            interval
        )
    )

    if ledger and len(ledger) % interval != 0:
        expected_counts.append(len(ledger))

    actual_counts = [
        checkpoint["payload"]["count"]
        for checkpoint in checkpoints
    ]

    if actual_counts != expected_counts:
        return False

    for checkpoint in checkpoints:

        payload = checkpoint["payload"]
        signature = checkpoint["signature"]

        try:

            public_key.verify(
                signature,
                serialize(payload)
            )

        except InvalidSignature:
            return False

        if payload["election_id"] != ELECTION_ID:
            return False

        count = payload["count"]

        if count <= 0 or count > len(ledger):
            return False

        if (
            ledger[count - 1]["hash"]
            != payload["latest_hash"]
        ):
            return False

    return True
```

### 8. Hash-Chain Recomputation

```python
def recompute_chain(ledger):

    previous_hash = GENESIS_HASH

    for index, record in enumerate(
        ledger, start=1
    ):

        record["sequence"] = index

        record["previous_hash"] = previous_hash

        record["hash"] = calculate_record_hash(
            record
        )

        previous_hash = record["hash"]

    return ledger
```

### 9. Tampering Attack Simulation

```python
def change_candidate(record):

    record["candidate"] = next(
        candidate
        for candidate in ["A", "B", "C"]
        if candidate != record["candidate"]
    )


def simulate_attack(ledger, attack):

    modified = copy.deepcopy(ledger)

    if attack == "Single Modification":

        change_candidate(modified[5])

    elif attack == "Multiple Modification":

        for index in [5, 10, 15, 20, 25]:

            change_candidate(modified[index])

    elif attack == "Record Deletion":

        del modified[5]

    elif attack == "Record Insertion":

        fake_record = copy.deepcopy(
            modified[5]
        )

        fake_record["ballot_id"] = str(
            uuid.uuid4()
        )

        modified.insert(5, fake_record)

    elif attack == "Full Chain Recomputation":

        change_candidate(modified[5])

        modified = recompute_chain(modified)

    elif attack == "Deletion and Recomputation":

        del modified[5]

        modified = recompute_chain(modified)

    elif attack == "Ledger Truncation":

        modified = modified[:-1]

    else:

        raise ValueError("Unknown attack")

    return modified
```

### 10. Tamper Detection Experiment

```python
attacks = [
    "Single Modification",
    "Multiple Modification",
    "Record Deletion",
    "Record Insertion",
    "Full Chain Recomputation",
    "Deletion and Recomputation",
    "Ledger Truncation"
]

results = []

for attack in attacks:

    baseline_detected = 0
    proposed_detected = 0

    for trial in range(30):

        private_key = Ed25519PrivateKey.generate()

        public_key = private_key.public_key()

        ballots = generate_ballots(100)

        ledger, checkpoints, _ = build_ledger(
            ballots,
            private_key
        )

        assert verify_hash_chain(ledger)

        assert verify_checkpoints(
            ledger,
            checkpoints,
            public_key
        )

        modified = simulate_attack(
            ledger,
            attack
        )

        if not verify_hash_chain(modified):

            baseline_detected += 1

        if not verify_checkpoints(
            modified,
            checkpoints,
            public_key
        ):

            proposed_detected += 1

    results.append({
        "Attack": attack,
        "Trials": 30,
        "Conventional": baseline_detected,
        "Proposed": proposed_detected
    })

detection_df = pd.DataFrame(results)

print(detection_df.to_string(index=False))

detection_df.to_csv(
    "results/Table_1_Tamper_Detection.csv",
    index=False
)
```

## Tamper Detection Output

The following detection results are reported in the research paper.

| Attack Scenario | Trials | Conventional | Proposed |
|---|---:|---:|---:|
| Single Modification | 30 | 30 | 30 |
| Multiple Modification | 30 | 30 | 30 |
| Record Deletion | 30 | 30 | 30 |
| Record Insertion | 30 | 30 | 30 |
| Full Chain Recomputation | 30 | 0 | 30 |
| Deletion and Recomputation | 30 | 0 | 30 |
| Ledger Truncation | 30 | 0 | 30 |
| Total | 210 | 120 | 210 |

### 11. Performance Evaluation

```python
sizes = [100, 500, 1000, 5000, 10000]

performance_results = []

for size in sizes:

    baseline_processing = []
    proposed_processing = []

    baseline_verification = []
    proposed_verification = []

    checkpoint_generation = []

    for repetition in range(5):

        ballots = generate_ballots(size)

        private_key = Ed25519PrivateKey.generate()

        public_key = private_key.public_key()

        start = time.perf_counter()

        baseline, _, _ = build_ledger(ballots)

        baseline_processing.append(
            (time.perf_counter() - start) * 1000
        )

        start = time.perf_counter()

        proposed, checkpoints, times = build_ledger(
            ballots,
            private_key
        )

        proposed_processing.append(
            (time.perf_counter() - start) * 1000
        )

        checkpoint_generation.extend(times)

        start = time.perf_counter()

        baseline_valid = verify_hash_chain(
            baseline
        )

        baseline_verification.append(
            (time.perf_counter() - start) * 1000
        )

        start = time.perf_counter()

        proposed_valid = verify_checkpoints(
            proposed,
            checkpoints,
            public_key
        )

        proposed_verification.append(
            (time.perf_counter() - start) * 1000
        )

        assert baseline_valid
        assert proposed_valid

    baseline_mean = statistics.mean(
        baseline_processing
    )

    proposed_mean = statistics.mean(
        proposed_processing
    )

    overhead = (
        (proposed_mean - baseline_mean)
        / baseline_mean
    ) * 100

    performance_results.append({

        "Votes": size,

        "Baseline Processing (ms)":
            baseline_mean,

        "Proposed Processing (ms)":
            proposed_mean,

        "Baseline Verification (ms)":
            statistics.mean(
                baseline_verification
            ),

        "Proposed Verification (ms)":
            statistics.mean(
                proposed_verification
            ),

        "Checkpoint Generation (ms)":
            statistics.mean(
                checkpoint_generation
            ),

        "Overhead (%)":
            overhead
    })

performance_df = pd.DataFrame(
    performance_results
)

print(performance_df.round(3).to_string(
    index=False
))

performance_df.to_csv(
    "results/Table_2_Performance_Analysis.csv",
    index=False
)
```

## Reported Performance Results

The original manuscript reports the following approximate measurements for 10,000 synthetic voting records.

| Parameter | Reported Value |
|---|---:|
| Conventional ledger processing | 100 ms |
| Proposed ledger processing | 175 ms |
| Conventional ledger verification | 94 ms |
| Proposed ledger verification | 335 ms |
| Computational overhead | 75% |

These are previously reported measurements, not measurements generated by this reconstructed code. Execution times may vary depending on the runtime environment.

### 12. Overall Detection Rate

```python
total_trials = detection_df["Trials"].sum()

baseline_total = detection_df[
    "Conventional"
].sum()

proposed_total = detection_df[
    "Proposed"
].sum()

baseline_rate = (
    baseline_total / total_trials
) * 100

proposed_rate = (
    proposed_total / total_trials
) * 100

summary_df = pd.DataFrame({

    "Method": [
        "Conventional",
        "Proposed"
    ],

    "Detected": [
        baseline_total,
        proposed_total
    ],

    "Total Trials": [
        total_trials,
        total_trials
    ],

    "Detection Rate (%)": [
        baseline_rate,
        proposed_rate
    ]
})

print(summary_df.round(2).to_string(
    index=False
))

summary_df.to_csv(
    "results/Table_3_Detection_Summary.csv",
    index=False
)
```

## Reported Detection Summary

| Method | Detected | Total Trials | Detection Rate |
|---|---:|---:|---:|
| Conventional | 120 | 210 | 57.14% |
| Proposed | 210 | 210 | 100% |

The improvement is 42.86 percentage points across the selected simulated attack scenarios.

### 13. Graph Generation

```python
plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10
})


def save_figure(filename):

    plt.tight_layout()

    plt.savefig(
        "figures/" + filename,
        dpi=600,
        bbox_inches="tight"
    )

    plt.show()
    plt.close()
```

### Figure 1: Tamper Detection

```python
ax = detection_df.set_index("Attack")[
    ["Conventional", "Proposed"]
].plot(
    kind="bar",
    color=["white", "gray"],
    edgecolor="black",
    figsize=(10, 5)
)

plt.ylabel("Detected Attacks")
plt.xlabel("Attack Scenarios")
plt.xticks(rotation=35, ha="right")
plt.legend()

save_figure("Fig_1_Tamper_Detection.png")
```
<img width="5856" height="2931" alt="Fig_1_Tamper_Detection" src="https://github.com/user-attachments/assets/47881a62-dc61-46cf-b107-216a6d5cae4d" />


### Figure 2: Vote Processing Performance

```python
plt.figure(figsize=(7, 4))

plt.plot(
    performance_df["Votes"],
    performance_df["Baseline Processing (ms)"],
    "ko--",
    label="Conventional"
)

plt.plot(
    performance_df["Votes"],
    performance_df["Proposed Processing (ms)"],
    "ks-",
    label="Proposed"
)

plt.xlabel("Number of Voting Records")
plt.ylabel("Processing Time (ms)")
plt.legend()
plt.grid(alpha=0.3)

save_figure("Fig_2_Vote_Processing_Time.png")
```

<img width="4125" height="2930" alt="Fig_2_Vote_Processing_Time" src="https://github.com/user-attachments/assets/38ae45e6-1218-4934-8939-e60ff74013dc" />


### Figure 3: Ledger Verification Performance

```python
plt.figure(figsize=(7, 4))

plt.plot(
    performance_df["Votes"],
    performance_df["Baseline Verification (ms)"],
    "ko--",
    label="Conventional"
)

plt.plot(
    performance_df["Votes"],
    performance_df["Proposed Verification (ms)"],
    "ks-",
    label="Proposed"
)

plt.xlabel("Number of Voting Records")
plt.ylabel("Verification Time (ms)")
plt.legend()
plt.grid(alpha=0.3)

save_figure("Fig_3_Verification_Time.png")
```

<img width="4125" height="2930" alt="Fig_3_Verification_Time" src="https://github.com/user-attachments/assets/9a6c8976-9468-498e-8288-a067396e0246" />


### Figure 4: Checkpoint Generation

```python
plt.figure(figsize=(7, 4))

plt.plot(
    performance_df["Votes"],
    performance_df["Checkpoint Generation (ms)"],
    "ko-"
)

plt.xlabel("Number of Voting Records")
plt.ylabel("Checkpoint Generation Time (ms)")
plt.grid(alpha=0.3)

save_figure("Fig_4_Checkpoint_Generation.png")
```

<img width="4124" height="2930" alt="Fig_4_Checkpoint_Generation" src="https://github.com/user-attachments/assets/e27e4393-da7d-447d-bcad-aaaf84de04eb" />


### Figure 5: Overall Detection Rate

```python
plt.figure(figsize=(6, 4))

bars = plt.bar(
    ["Conventional", "Proposed"],
    [baseline_rate, proposed_rate],
    color=["white", "gray"],
    edgecolor="black"
)

for bar in bars:

    height = bar.get_height()

    plt.text(
        bar.get_x() + bar.get_width() / 2,
        height + 2,
        f"{height:.2f}%",
        ha="center"
    )

plt.ylabel("Detection Rate (%)")
plt.ylim(0, 110)

save_figure("Fig_5_Detection_Rate.png")
```
<img width="3523" height="2932" alt="Fig_5_Detection_Rate" src="https://github.com/user-attachments/assets/1eb8239a-ca07-4249-9aa9-43d14b338c09" />


### Figure 6: Computational Overhead

```python
plt.figure(figsize=(7, 4))

plt.plot(
    performance_df["Votes"],
    performance_df["Overhead (%)"],
    "ks-"
)

plt.xlabel("Number of Voting Records")
plt.ylabel("Computational Overhead (%)")
plt.grid(alpha=0.3)

save_figure("Fig_6_Performance_Overhead.png")
```

<img width="4125" height="2930" alt="Fig_6_Performance_Overhead" src="https://github.com/user-attachments/assets/49cad4e6-ef7c-4d48-b09f-bb22c9fc85bb" />


## Security Analysis

The framework provides historical integrity verification through independently retained digitally signed checkpoints.

It is designed to detect:

- Unauthorized ballot modification.
- Multiple-record manipulation.
- Record deletion.
- Unauthorized record insertion.
- Historical hash-chain recomputation.
- Record deletion followed by recomputation.
- Ledger truncation affecting checkpointed records.

The security mechanism assumes that the witness private key and complete checkpoint history remain protected from the primary ledger attacker.

## Limitations

- The current implementation is a Python experimental prototype.
- Synthetic voting records are used.
- The independent witness is simulated.
- Network communication costs are excluded.
- Database transaction costs are excluded.
- The complete web application is not evaluated.
- Tampering before checkpoint preservation may remain undetected.
- Simultaneous compromise of the ledger and witness may undermine integrity verification.
- Ballot secrecy and coercion resistance are outside the scope of this prototype.

## Future Work

- Independent witness server deployment.
- Web-based voting application integration.
- Concurrent voting workload evaluation.
- Checkpoint interval optimization.
- Multiple independent witness integration.
- Privacy-preserving voting mechanisms.

## Conclusion

The proposed independent checkpoint-based framework demonstrates the potential of combining SHA-256 hash linking and Ed25519 digital signatures for historical voting ledger integrity verification.

The manuscript reports a detection rate of 100% for the proposed framework compared with 57.14% for conventional hash-chain verification across 210 selected simulated attack trials.

These results are limited to the evaluated attack scenarios and specified threat model.

## References

1. NIST, Secure Hash Standard (SHS), FIPS 180-4.

   https://doi.org/10.6028/NIST.FIPS.180-4

2. S. Josefsson and I. Liusvaara, Edwards-Curve Digital Signature Algorithm (EdDSA), RFC 8032.

   https://doi.org/10.17487/RFC8032

3. E. Syta et al., Keeping Authorities Honest or Bust with Decentralized Witness Cosigning.

   https://doi.org/10.1109/SP.2016.38

## Academic Disclaimer

This project is intended for academic research and experimental evaluation. It is not a production-ready electronic voting system and must not be used in real elections without further implementation, independent security assessment, and validation.
