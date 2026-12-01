# Secret-Key Encryption: Eve's Evidence Locker

A **CyberRangeCZ Platform** training built from the SEED Labs *Secret-Key Encryption Lab*
(Wenliang Du). Eight levels, one per attack or mistake: frequency analysis, encryption modes,
ECB leakage, padding, error propagation, IV reuse, a predictable-IV oracle and a weak key.
Every student gets **personalised files and a different flag** (APG variant answers).

> Licence and credit: derived from the SEED Labs material (© Wenliang Du, **CC BY-NC-SA 4.0**).
> Reused: the Task 1 ciphertext, `freq.py`, `sample_code.py`, the word list, `pic_original.bmp`, and the
> encryption-oracle sources (modified, see below). This repository is therefore shared under the
> same licence: non-commercial, share-alike, with the original notice intact.

## Topology

| Host | Image | IP | Role |
|------|-------|----|------|
| `attacker` | `seed` | `10.1.26.23` | Student workstation (Eve). `~/crypto-lab/` holds all evidence. |
| `server` | `seed` | `10.1.26.9` | Bob's oracle on tcp/3000 (Level 9). **Hidden**, no student account, no shell. |
| `router` | `debian-12-x86_64` | `10.1.26.1` | Gateway to the WAN (apt during provisioning). |

Network `seed-switch` = `10.1.26.0/24` (user-accessible). Student login: `user-access` (the account the `user-access` role creates; password as shown by the platform).

## Levels

| Level | SEED task | The mistake | How the per-student flag reaches the student |
|:-:|---|---|---|
| 1-2 | | briefing, login (passkey `start`) | none |
| 3 | 1 Frequency analysis | monoalphabetic substitution | The SEED ciphertext is **re-keyed with a random permutation per student**; an extra last line (same key) carries a 12-letter passphrase that opens `vault.enc` (holds the flag). |
| 4 | 2 Ciphers and modes | leaked key+IV, unknown mode | Memo encrypted with a per-student mode out of `aes-128-{cbc,cfb,ofb,ctr,ecb}`; the flag is in the plaintext. |
| 5 | 3 ECB vs CBC | ECB on an image | A 10-digit hex code is drawn into a bitmap, ECB-encrypted; the code is the passphrase of `vault.enc`. |
| 6 | 4 Padding | `-nopad` data | `report.enc` was encrypted without padding: a plain `openssl enc -d` says `bad decrypt` and withholds the flag block; `-nopad` shows it. |
| 7 | 5 Error propagation | one flipped bit in CBC | The ciphertext has bit 0 of byte 55 flipped; block 3 is garbage and **flag[6] is wrong by one bit** until the student understands CBC propagation. |
| 8 | 6.1 / 6.2 IV | same IV in OFB | `P2 = C2 XOR C1 XOR P1`; the flag is inside `P2`. |
| 9 | 6.3 Predictable IV | chosen-plaintext on CBC | `server` VM: oracle with 20 rounds, a random Yes/No each round. The flag is printed only after 20 correct answers in a row. Needs a script. |
| 10 | 7 Weak key | dictionary word as AES key | Per-student word from `words.txt` (+`#` padding) encrypts `This is a top secret. The flag is: <flag>`. |

Scoring: 800 points over eight levels (100 / 60 / 100 / 60 / 80 / 100 / 150 / 150); hints cost 10-30 each;
estimated duration 205 minutes (the two code-writing levels take about 40 each).

## Repository layout

```
topology.yml                      VMs, router, network, IPs (server is hidden)
variables.yml                     APG variables: flag_task1 .. flag_task7, flag_task62, flag_task63
training.json                     training definition (GENERATED, see tools/build_training.py)
game_design.md                    narrative and per-level design notes
provisioning/
  requirements.yml                community roles (VERIFY against your BOF repo!)
  playbook.yml                    hosts -> roles
  host_vars/attacker.yml          ansible_python_interpreter
  roles/attacker/                 student workstation
    files/generate_challenges.py    per-student generator (stdlib + openssl CLI only)
    files/static/                   SEED files + oracle_client.py skeleton
  roles/server/                   Bob's oracle: builds from source, systemd service, plants flag_task63
    files/oracle/                   SEED oracle sources, modified (see below)
tools/build_training.py           builds training.json from the level texts + tools/snippets/
tools/snippets/                   every code snippet shown to students (tested!)
tests/                            run_all.sh and four suites (see "Testing")
```

## Deploy

1. **Before the first deployment**, read "Open items" below.
2. *Sandboxes > Definition > Create*: URL of this repo, revision `main`.
3. *Sandboxes > Pool > Create* from that definition (size 1 to test), tick **Generate variant sandboxes**, then *Allocate*.
4. *Trainings > Definition > Upload* `training.json`.
5. *Trainings > Instance > Create*: choose the pool; keep variant answers on.
6. Smoke test as a student with the reference solutions (`reference_solution` of every level, or
   `tests/solve_oracle.py HOST 3000` for Level 9).

To change a level text, edit `tools/build_training.py` and run `python3 tools/build_training.py`.
**Do not hand-edit `training.json`**: `tests/test_repo.py` fails when it drifts.

## Open items: not verifiable from outside the platform

These are the parts I could **not** test, because they need the real cloud:

1. **`provisioning/requirements.yml` and the three common roles in `playbook.yml`** (`user-access`, `chrony`,
   `sandbox-logging`) are a best-effort reconstruction. The repository URLs and pins are the same for every
   CyberRangeCZ lab, so copy them from your working buffer-overflow repo.
2. **Student account.** The `user-access` role creates `user-access` (confirmed by a real deployment log), so the `attacker` role's `student_user` defaults to that. The role runs after `user-access`, asserts that `/home/<student_user>` exists and fails with a clear message otherwise. If you configure `user-access` to create another name, override `student_user` (e.g. in `host_vars/attacker.yml`).
3. **Images and flavors**: `seed`, `debian-12-x86_64`, `m1.medium`, `m1.small` are copied from the BOF lab. Check with
   `openstack image show` / `openstack flavor list`. The `seed` image must provide OpenSSL >= 1.1.1 (for `-pbkdf2`),
   `python3`, `gcc`, `libssl-dev`, `g++`, `make`, `xxd` and `eog`. Missing ones are installed through apt via the router.
4. **`hidden: True`** on the server host is documented by the platform, but check on a test sandbox that the hidden VM
   is still reachable from `attacker` on tcp/3000 (it should be: hidden only affects the user's topology view).
5. **GUI**: Level 5 expects the student to open an image (`eog`). Students with SSH only can use hint 3 (ASCII art).
6. The Ansible roles were run for real against a local target and the oracle ran as the unprivileged `oracle`
   user, but **not** under systemd and **not** on the `seed` image (Python 3.8 / OpenSSL 1.1.1). The generator is
   checked for Python 3.8 *syntax* and uses only the stdlib; the `openssl enc` options used exist in 1.1.1.

## Flags & character sets

APG `password` promises only "randomly generated characters", so **no level depends on the flag's alphabet**:
the flag is never run through a letter-only cipher, never drawn in a picture to be read by eye, never passed
through a shell command line, and is written by Ansible modules (`copy: content=`, `to_json`), not by `echo`.
Where something must be read by a human (Level 3's passphrase, Level 5's code) the *readable secret is generated
separately* (letters / hex digits) and only unlocks a vault that contains the flag. All derived secrets come from
HMAC-SHA256 keyed with the flag, so a re-provision regenerates byte-identical files and the flag of one student
tells nothing about another's files. The tests use flags full of `$ ' " ` # { } \ %`.

## Changes to the SEED oracle (Level 9)

`known_iv.cpp` / `server.cpp` / `utils.hpp` are modified; each file says so in its header.

| Change | Why |
|---|---|
| Bob's secret is random **per round** (the original always encrypted `Yes`) | otherwise the answer is known without attacking anything |
| 20 rounds, `answer Yes/No`, flag only after 20 in a row | per-student flag that cannot be guessed (2^-20) and requires scripting the attack |
| `execl()` argument list NULL-terminated | undefined behaviour in the original |
| `select()` on the read set; children close the listener; `SIGCHLD` ignored | correctness / no zombies |
| EOF on stdin ends the session | the original spun at 100% CPU when a client disconnected |
| `unhexlify()` rewritten, length limited | the original dereferenced NULL on invalid hex |
| 15-minute session timeout | idle connections |

The cryptographic flaw itself, predictable IVs, is unchanged, and the next IV is still printed (as in SEED).

## Testing

```
bash tests/run_all.sh        # about 1-2 minutes, no root needed; needs openssl, gcc+libssl-dev, g++, python3, PyYAML
```

| Suite | What it proves |
|---|---|
| `test_student_paths.py` | Runs the generator with hostile flags, then **plays each level as a student** (frequency-analysis solver, openssl, XOR, dictionary attack, reading the ECB picture) and checks that the recovered flag is the injected one; wrong-mode / no-`-nopad` attempts do not leak; determinism; per-student uniqueness. |
| `test_snippets.py` | Executes every hint/solution snippet in `tools/snippets/` from the folder the student would be in. |
| `test_oracle.sh` | Builds the oracle from the repo sources, attacks it (reference solution and the student skeleton), malformed input, disconnects, concurrency. |
| `test_repo.py` | `training.json` up to date; variable names agree across `variables.yml`, `training.json` and roles (Gotcha #1); IPs/ports agree across topology, texts and code; `no_log` on flag tasks; Python 3.8 syntax; **the student workspace contains exactly the intended files**. |

The Ansible roles were also run for real (`ansible-playbook`, local connection, `--skip-tags service`): flags with
quotes, `$`, `#` and braces came through intact; the scratch directory with flags was removed; the student's
home contains no clear-text flag; `flag_task63` is `root:oracle 0440` and unreadable by other users.
