#!/usr/bin/env python3
"""Builds training.json (the CyberRangeCZ training definition) from the level texts below and
the tested code snippets in tools/snippets/.   python3 tools/build_training.py

The committed training.json is this script's output; tests/test_repo.py fails if they drift.
Level texts are written for students: second person, commands relative to ~/crypto-lab.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def snip(name):
    return open(os.path.join(HERE, "snippets", name)).read().rstrip("\n")


def code(text, lang=""):
    return "```%s\n%s\n```" % (lang, text.strip("\n"))


VAULT_CMD = "openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -in vault.enc -pass pass:<PASSPHRASE>"
SAMPLE_KEY = "00112233445566778889aabbccddeeff"
SAMPLE_IV = "0102030405060708090a0b0c0d0e0f10"

# --------------------------------------------------------------------------- INFO / ACCESS
INFO = """# Eve's Evidence Locker — Secret-Key Encryption

**Acme Logistics** hired you to audit how it uses encryption. Its engineers know that AES is
strong, yet over the years they have used it, and its older cousins, in all the classic wrong ways.
You play **Eve**, the attacker, and you have been handed eight pieces of intercepted evidence.
Every piece is protected by a *different mistake*. Break the mistake, not the cipher.

Each level hides a **16-character flag**. It is unique to your sandbox, so it is no use asking
a classmate for it. Submit it in the box of the level.

## Your sandbox

| Machine | Address | What it is |
|---------|---------|------------|
| `attacker` | `10.1.26.23` | **Your workstation** (SEED Ubuntu). Everything lives in `~/crypto-lab/`, one folder per level. |
| Bob's oracle | `10.1.26.9`, port `3000` | A service you can only talk to over the network (Level 9). There is no shell on that machine. |

Log in as `user-access` (the credentials are shown by the platform for this machine). The tools you need are installed: `openssl`, `xxd`,
`python3`, `gcc` with the OpenSSL headers (`-lcrypto`), `eog` (image viewer).

## Levels

| # | Topic | The mistake |
|---|-------|-------------|
| 3 | Frequency analysis | A monoalphabetic substitution cipher |
| 4 | Ciphers and modes | A leaked key and IV, but which mode was it? |
| 5 | ECB vs CBC | Encrypting a picture block by block |
| 6 | Padding | What PKCS#5 padding really is |
| 7 | Error propagation | One flipped bit in transit |
| 8 | Reused IV | The same key and IV for two messages (OFB) |
| 9 | Predictable IV | A chosen-plaintext attack on CBC |
| 10 | Weak key | A dictionary word as an AES key |

## Rules of the game

* Every level has a limited number of wrong answers (10).
* Hints cost points. The solution costs all the points of the level.
* `openssl enc` is your friend: `man enc`, `openssl enc -ciphers`.
* Background: *Computer & Internet Security: A Hands-on Approach*, Wenliang Du, chapter 21.

> Based on the SEED Labs *Secret-Key Encryption Lab* by Wenliang Du (CC BY-NC-SA 4.0).
"""

ACCESS_CLOUD = """# Log in to your workstation

Open the **attacker** machine from the sandbox topology (**Open GUI**, or SSH to `10.1.26.23`).

* user: `user-access`
* password: the one the platform shows for this machine

Open a terminal and look around:

```
cd ~/crypto-lab
ls
```

You should see the folders `task1` … `task7`. They hold the evidence; the level texts tell you
which folder belongs to which level. When you are in, enter the passkey **`start`** below.
"""

ACCESS_LOCAL = """# Log in to your workstation

Log in to the **attacker** VM as `user-access`, open a terminal and run
`ls ~/crypto-lab`. You should see the folders `task1` … `task7`.
Enter the passkey **`start`** to continue.
"""

# --------------------------------------------------------------------------- Task 1
T1_CONTENT = """# Level 3 — Frequency analysis (Task 1)

Acme's security officer encrypted an article with a **monoalphabetic substitution cipher**: each
letter is always replaced by the same, other letter. Spaces and line breaks were left alone, and
capitals, digits and punctuation were removed beforehand. Your copy uses **your own random key**.

Work in `~/crypto-lab/task1/`:

* `ciphertext.txt`: the encrypted English article. Its **last line** is an extra sentence, the
  officer's note to himself, enciphered with the same key.
* `freq.py`: prints the most common letters, letter pairs (bigrams) and triples (trigrams) of
  `ciphertext.txt`. Run it inside the folder: `python3 freq.py`.
* `vault.enc`: the flag, locked with the passphrase from that last line.

## Your job

1. Recover the key by frequency analysis and read the article.
2. Decrypt the last line. It starts with `the vault passphrase is`, followed by **12 letters**.
3. Unlock the vault:

""" + code(VAULT_CMD) + """

4. Submit the 16 characters it prints.

Work in capitals for what you have solved, so you never confuse plaintext with ciphertext. With
`tr` you replace letters in a file, for example `a`, `e` and `t` by `X`, `G` and `E`:

```
tr 'aet' 'XGE' < in.txt > out.txt
```

The 12 passphrase letters were chosen among letters that are frequent in the article, so each of
them can be pinned down exactly. Rare letters (`j`, `q`, `x`, `z`) may stay unknown; that is fine.
"""
T1_HINTS = [
    ("Start with single letters", "Run `python3 freq.py`. In English the most frequent letters are "
     "`e t a o i n s h r`. The most frequent ciphertext letter is very probably `e`. Spaces are kept, so "
     "one-letter words can only be `a` or `i`.", 10),
    ("The trigram THE", "The most frequent trigram of English is `the`, and the most frequent bigrams "
     "include `th`, `he`, `in`, `er`, `an`. Compare them with the top bigrams and trigrams that "
     "`freq.py` prints; that fixes `t`, `h`, `e`. Then look at two- and three-letter words (`of`, `to`, "
     "`and`, `is`, `it`, `was`).", 15),
    ("Work in capitals", "After each guess, apply it with `tr` and capital letters (see the task text) and "
     "read the result: partly decrypted words such as `THE` or `AND` give you the next letters for free. "
     "Once about a dozen letters are right, the text is readable and the rest follows from context.", 20),
]
T1_SOLUTION = """1. `python3 freq.py` and note the top letters, bigrams and trigrams.
2. The most frequent trigram is `the`; the most frequent single letter is `e`. Both give `t`, `h`, `e`.
3. Substitute what you know with capitals (`tr`), then read: one-letter words are `a`/`i`; frequent
   short words (`of`, `to`, `in`, `and`) fix further letters; every new letter makes more words visible.
4. When the text reads like English, write down the full table and apply it to the **last line**:
   `tail -n 1 ciphertext.txt | tr '<26 cipher letters>' '<26 plain letters>'`.
5. The result is `the vault passphrase is` plus 12 letters. Use them as `<PASSPHRASE>` in the `openssl` command
   of the task: it prints the flag.

*Why it works:* a substitution cipher keeps the statistics of the language. Only the labels of the
letters change, so frequency analysis reads them back."""
T1_REF = """# cipher letters (a..z, in this order) and the plain letters they stand for, once you know them:
CIPHER=abcdefghijklmnopqrstuvwxyz
PLAIN=<your 26 recovered plain letters>
tail -n 1 ciphertext.txt | tr $CIPHER $PLAIN          # -> the vault passphrase is ............
""" + VAULT_CMD

# --------------------------------------------------------------------------- Task 2
T2_CONTENT = """# Level 4 — Ciphers and modes (Task 2)

A mail relay logged an encrypted memo. The sender's script printed the **key and the IV** into the
log, but not the **name of the cipher** it used. Work in `~/crypto-lab/task2/`:

* `message.enc`: the encrypted memo (binary).
* `notes.txt`: the leaked key and IV (hex) and the list of candidate ciphers.

You decrypt with `openssl enc`. The options you need:

| option | meaning |
|--------|---------|
| `-d` / `-e` | decrypt / encrypt |
| `-in <file>` / `-out <file>` | input / output file |
| `-aes-128-cbc`, `-aes-128-cfb`, … | the cipher and its mode |
| `-K <hex>` / `-iv <hex>` | the key / the IV, as hex digits |

For example:

```
openssl enc -d -aes-128-cbc -in message.enc -K <key> -iv <iv>
```

## Your job

Try **at least three** of the candidate ciphers. Exactly one decrypts the memo to readable text.
The memo contains the **vault code**: submit it (16 characters).

*Think about it (not scored):* some wrong guesses decrypt the first 16 bytes correctly and the rest to
garbage. Which modes behave like that, and why? Which of the modes need padding?
"""
T2_HINTS = [
    ("Try them all", "A loop saves typing:\n\n" + code(snip("t2_loop.sh"), "bash") +
     "\n\nOnly one of them prints the memo in full.", 10),
    ("Half-right is a clue", "If the first 16 bytes read fine and then garbage follows, you are close: you "
     "found a mode from the same family. CFB, OFB and CTR all start by encrypting the IV, so their first "
     "block is identical. Check the others.", 10),
]
T2_SOLUTION = """Decrypt `message.enc` with each candidate (see the loop in the hint). Only the right mode gives the
whole memo; it ends with `the vault code is: ` followed by the flag.

CBC and ECB are block modes with padding; a wrong *block* mode usually fails with `bad decrypt`. CFB, OFB
and CTR turn AES into a stream cipher: ciphertext = plaintext XOR keystream, and the first keystream block
is `E(K, IV)` for all three, which is why a wrong guess within that family still decrypts the first
16 bytes correctly. They need no padding."""
T2_REF = code(snip("t2_loop.sh"), "bash")

# --------------------------------------------------------------------------- Task 3
T3_CONTENT = """# Level 5 — ECB vs CBC (Task 3)

Acme wanted to hide a picture, so they encrypted it with AES. Which **mode** they used matters a lot.
Work in `~/crypto-lab/task3/`.

## Part A — see it yourself (practice, not scored)

`pic_original.bmp` is a simple picture. Encrypt it twice, once in ECB and once in CBC mode:

""" + code("""openssl enc -aes-128-ecb -e -in pic_original.bmp -out p_ecb.bmp -K %s
openssl enc -aes-128-cbc -e -in pic_original.bmp -out p_cbc.bmp -K %s -iv %s""" % (SAMPLE_KEY, SAMPLE_KEY, SAMPLE_IV), "bash") + """

A BMP file starts with a **54-byte header**, which is now encrypted too, so no viewer will open the
result. Give each encrypted picture the original header and look at it:

""" + code("""head -c 54 pic_original.bmp > header
tail -c +55 p_ecb.bmp  > body
cat header body > view_ecb.bmp        # same with p_cbc.bmp -> view_cbc.bmp
eog view_ecb.bmp &""", "bash") + """

Can you tell what the original picture shows? In which mode? Why?

## Part B — the intercepted picture (scored)

`intercepted.bmp.enc` is a 24-bit bitmap that was encrypted with AES-128 in **ECB mode** under a key you
do not have. `template.bmp` is a blank picture of **the same size and format** from the same program.
Rebuild a viewable picture with the header of the template:

""" + code("""head -c 54 template.bmp > header
tail -c +55 intercepted.bmp.enc > body
cat header body > view.bmp
eog view.bmp &""", "bash") + """

The picture shows a **code of 10 characters** (digits `0`-`9` and letters `A`-`F`). Use it as the
passphrase of the vault:

""" + code("openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -in vault.enc -pass pass:<CODE>") + """

The vault holds the flag. Submit it.
"""
T3_HINTS = [
    ("Why a header?", "The encrypted file begins with an encrypted header, so viewers reject it. The "
     "header of `template.bmp` is valid for your picture (same size, same format), so use its first 54 bytes "
     "and the encrypted pixel data of `intercepted.bmp.enc` from byte 55 on.", 10),
    ("How to read it", "In ECB, equal plaintext blocks give equal ciphertext blocks, so the shapes of the "
     "letters survive as a different texture. Ink and background look like two different colour patterns. "
     "Each letter is built from a 5 x 7 grid of dots; zoom in or step back from the screen.", 15),
    ("No GUI? Draw it in the terminal", "Save this as `ascii.py` next to `view.bmp` and run `python3 ascii.py`. "
     "It turns the two most common ciphertext blocks (background and ink) into `.` and `#`:\n\n" +
     code(snip("t3_ascii_picture.py"), "python") + "\n\nThe ten glyphs appear in a row, 5 columns wide each. Read the code.", 30),
]
T3_SOLUTION = """Build `view.bmp` with the header of `template.bmp`, open it, and read the 10-character code drawn
in it. ECB encrypts every 16-byte block independently, so identical plaintext blocks (the uniform ink and
the uniform background) give identical ciphertext blocks, and the shape of the text is preserved. The code
is the passphrase of `vault.enc`:

`openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -in vault.enc -pass pass:<CODE>`

In CBC mode each block is XORed with the previous ciphertext block before encryption, so identical
plaintext blocks give different ciphertext blocks and the picture of Part A comes out as pure noise."""
T3_REF = code("""head -c 54 template.bmp > header
tail -c +55 intercepted.bmp.enc > body
cat header body > view.bmp
eog view.bmp            # or: python3 ascii.py   (see hint 3)
openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -in vault.enc -pass pass:<CODE>""", "bash")

# --------------------------------------------------------------------------- Task 4
T4_CONTENT = """# Level 6 — Padding (Task 4)

A block cipher works on whole blocks (16 bytes for AES). If the data is not a multiple of the block
size it has to be **padded**. Work in `~/crypto-lab/task4/`.

## Part A — what does the padding look like? (practice, not scored)

Create files of 5, 10 and 16 bytes (`-n` stops `echo` from adding a newline) and encrypt them with
AES-128-CBC:

""" + code("""echo -n "12345"            > f5.txt
echo -n "1234567890"       > f10.txt
echo -n "1234567890ABCDEF" > f16.txt
for f in f5 f10 f16; do
  openssl enc -aes-128-cbc -e -in $f.txt -out $f.enc -K %s -iv %s
done
ls -l f*.enc""" % (SAMPLE_KEY, SAMPLE_IV), "bash") + """

How big are the encrypted files? Decrypting normally strips the padding, so you cannot see it. The
option `-nopad` switches the padding off, and then you see what was really encrypted:

""" + code("openssl enc -aes-128-cbc -d -nopad -in f5.enc -K %s -iv %s | xxd" % (SAMPLE_KEY, SAMPLE_IV), "bash") + """

Which bytes were added to each file? Repeat the size experiment with ECB, CFB and OFB. Which modes pad?

## Part B — the broken archive (scored)

`report.enc` is an archive export encrypted by Acme's legacy exporter, and `notes.txt` has the
cipher, key and IV. It is **not** an ordinary `openssl enc` file, so the obvious decryption command
fails. Make it talk: the archive contains the flag (16 characters).
"""
T4_HINTS = [
    ("Read the error", "Run the plain decryption and read what `openssl` says: `bad decrypt`. When it removes "
     "the padding at the end it expects valid PKCS#5 padding bytes, and refuses (and withholds the last "
     "block) if they are not there.", 10),
    ("Switch the check off", "The exporter did not pad its data at all. Decrypt with the option `-nopad`, which "
     "disables padding handling on decryption, and read the end of the output.", 15),
]
T4_SOLUTION = """Part A: 5 -> 16 bytes (padding `0b` x 11), 10 -> 16 bytes (`06` x 6), 16 -> 32 bytes (a whole extra block of
`10` x 16, so that the decryptor can always tell padding from data). ECB and CBC pad; CFB, OFB (and CTR) do
not, because they only XOR a keystream with the data and work on any length.

Part B: the exporter encrypted with `-nopad`, so the last plaintext byte is not valid PKCS#5 padding and a normal
`openssl enc -d` fails with `bad decrypt`, discarding the final block, which holds the flag. With `-nopad` the
decryptor returns every block untouched."""
T4_REF = code("""KEY=$(awk '/^key/{print $3}' notes.txt); IV=$(awk '/^iv/{print $3}' notes.txt)
openssl enc -d -aes-128-cbc -nopad -in report.enc -K $KEY -iv $IV""", "bash")

# --------------------------------------------------------------------------- Task 5
T5_CONTENT = """# Level 7 — Error propagation (Task 5)

What happens if a ciphertext is damaged? That depends on the mode. Work in `~/crypto-lab/task5/`:

* `invoice.enc`: an encrypted invoice (more than 1000 bytes), AES-128 in **CBC** mode.
* `notes.txt`: the key and the IV, and a note about the transfer: **bit 0 (the least significant bit) of
  the 55th byte of the file was flipped**. Nothing else changed.

Decrypt it with the key and IV (`openssl enc -d -aes-128-cbc -in invoice.enc -K <key> -iv <iv>`). The
text is damaged in places. The invoice contains a **16-character access token** on the line right
before the first `line 001:` entry. In the damaged file one character of it is wrong.

## Your job

1. Find out *where* the damage is and *why* it is there.
2. Restore the token and submit it.

*Think about it (not scored):* before you try it, predict how much of the plaintext you would lose
with one flipped bit in ECB, CBC, CFB and OFB. Then check your predictions with a file of your own.
"""
T5_HINTS = [
    ("How CBC decrypts", "In CBC, `P[i] = D(C[i]) XOR C[i-1]`. A change in ciphertext block `C[k]` therefore "
     "affects two plaintext blocks. Which ones? Which block contains byte 55 (counting blocks from 0, 16 "
     "bytes each)?", 10),
    ("Where the flipped bit shows up", "`C[3]` (bytes 49-64) is corrupted, so `P[3]` decrypts to garbage, while in "
     "`P[4]` the **same bit** of the **same byte position** (byte 55 is the 7th byte of its block) is flipped. "
     "The access token lives in block 4: its 7th character is off by exactly that bit. Undo it, either in the "
     "token (XOR with 0x01) or, simpler, in the ciphertext before you decrypt.", 15),
    ("Repair the ciphertext", "Save this as `fix_bit.py` in the task folder; it flips the bit back in a copy of the file:\n\n" + code(snip("t5_fix_bit.py"), "python") +
     "\n\nNow decrypt `fixed.enc` with the key and IV from `notes.txt`.", 20),
]
T5_SOLUTION = """In CBC decryption `P[i] = D(C[i]) XOR C[i-1]`. Byte 55 (index 54) lies in ciphertext block 3. So

* `P[3]` = `D(C[3]) XOR C[2]` changes completely (AES diffusion): **16 garbage bytes**;
* `P[4]` = `D(C[4]) XOR C[3]` changes in exactly **one bit**, at the same position (bit 0 of the 7th byte of the block).

The access token is plaintext block 4, so its 7th character has bit 0 flipped. XOR it with `0x01`, or flip the
bit back in the ciphertext (byte index 54) and decrypt again; then the whole file is correct.

For one flipped ciphertext bit, the other modes behave like this: **ECB** loses one block (16 bytes) and nothing
else; **CBC** loses one block plus one bit in the next; **CFB** gets the one bit wrong in the same place and
loses the *next* block; **OFB** gets exactly that one bit wrong and nothing else, as a stream cipher does."""
T5_REF = code(snip("t5_fix_bit.py"), "python") + "\n\n" + code("""KEY=$(awk '/^key/{print $3}' notes.txt); IV=$(awk '/^iv/{print $3}' notes.txt)
python3 fix_bit.py
openssl enc -d -aes-128-cbc -in fixed.enc -K $KEY -iv $IV | head -3""", "bash")

# --------------------------------------------------------------------------- Task 6.1 / 6.2
T6_CONTENT = """# Level 8 — The reused IV (Tasks 6.1 and 6.2)

An IV must be **unique** for every message encrypted under the same key. Work in `~/crypto-lab/task6/`.

## Part A — why unique? (practice, not scored)

Encrypt the same message with two different IVs and then twice with the same IV, and compare the results:

""" + code("""echo -n "Meet me at the old bridge at midnight." > m.txt
openssl enc -aes-128-cbc -e -in m.txt -out a1.enc -K %s -iv 11111111111111111111111111111111
openssl enc -aes-128-cbc -e -in m.txt -out a2.enc -K %s -iv 22222222222222222222222222222222
openssl enc -aes-128-cbc -e -in m.txt -out a3.enc -K %s -iv 11111111111111111111111111111111
cmp a1.enc a2.enc; cmp a1.enc a3.enc""" % (SAMPLE_KEY, SAMPLE_KEY, SAMPLE_KEY), "bash") + """

What does an eavesdropper learn from `a1.enc` and `a3.enc`?

## Part B — known plaintext against OFB (scored)

Bob encrypted two messages with **AES-128 in OFB mode, under the same key and the same IV** (you know neither):

* `P1`: a public message, in `p1.txt`; its ciphertext `C1` is in `c1.hex`.
* `P2`: a secret message that contains the **flag**; its ciphertext `C2` is in `c2.hex`.

Recover `P2`. `sample_code.py` shows how to XOR byte strings in Python (ASCII and hex). The flag
is the 16-character secret inside `P2`.

*Think about it (not scored):* how much of `P2` could you reveal if Bob had used CFB instead of OFB?
"""
T6_HINTS = [
    ("What OFB does", "In OFB the key and IV produce a keystream `K` that does not depend on the message: "
     "`C = P XOR K`. If the IV is reused, the keystream is the same for both messages.", 10),
    ("XOR both ciphertexts", "`C1 XOR C2 = (P1 XOR K) XOR (P2 XOR K) = P1 XOR P2`. You know `C1`, `C2` and "
     "`P1`, so `P2` is one more XOR away.", 10),
    ("The whole recipe", "`P2 = C2 XOR C1 XOR P1`, byte by byte (the shorter of the inputs sets the length):\n\n" +
     code(snip("t6_xor.py"), "python"), 20),
]
T6_SOLUTION = """With OFB the keystream `K = E(E(...E(IV)))` depends only on key and IV. Both messages were encrypted with
the same `K`: `C1 = P1 XOR K` and `C2 = P2 XOR K`. Hence `P2 = C2 XOR C1 XOR P1`. Read `P2`: it contains the flag.

Part A: with the same IV the identical plaintexts give identical ciphertexts, which leaks that the same message
was sent again, with different IVs the ciphertexts differ.

With CFB the keystream of block `i` depends on the previous *ciphertext* block, so only the **first block**
(16 bytes) of `P2` would be revealed by the same trick; the later keystream blocks differ."""
T6_REF = code(snip("t6_xor.py"), "python")

# --------------------------------------------------------------------------- Task 6.3
T7_CONTENT = """# Level 9 — Predictable IV: a chosen-plaintext attack (Task 6.3)

Bob encrypts messages with AES-128-CBC and a **different IV for every message**, which is good, but his IVs
are **predictable**. Bob's oracle runs at `10.1.26.9`, port `3000`. Try it by hand first:

```
nc 10.1.26.9 3000
```

What you see in each round:

```
=== Round 1/20 ===
Bob's secret message is either "Yes" or "No", without quotations.
Bob's ciphertex: <hex>        <- Bob's secret, encrypted
The IV used    : <hex>        <- the IV Bob used

Next IV        : <hex>        <- the IV the oracle will use for YOUR next plaintext
Your plaintext : <you type a hex string>
Your ciphertext: <hex>
```

You may ask the oracle to encrypt as many plaintexts (as **hex strings**) as you want; the IV changes with
every one, and you are told the next one beforehand. Decide whether Bob's secret was `Yes` or `No` and tell
the oracle with `answer Yes` or `answer No`.

**A wrong answer ends the session, and Bob chooses a new secret in every round.** The oracle prints the **flag**
only after **20 correct answers in a row**, so you have to automate the attack.

## Your job

Work in `~/crypto-lab/task6/`. `oracle_client.py` already handles the network and the parsing. Implement the
function `decide()` (read the comments in the file), run `python3 oracle_client.py`, and submit the flag
the oracle prints at the end.
"""
T7_HINTS = [
    ("Think about the first block", "With CBC, the first ciphertext block is `E(P XOR IV)`. If you could make the oracle "
     "encrypt the **same block** `E(...)` that Bob encrypted, you could compare the two outputs. What must your "
     "plaintext be, given the IV Bob used and the IV the oracle will use for you?", 15),
    ("Cancel the IVs", "Let `P_bob` be Bob's padded guess (`Yes` or `No` padded to 16 bytes) and send "
     "`X = P_bob XOR IV_bob XOR IV_next`. The oracle computes `E(X XOR IV_next) = E(P_bob XOR IV_bob)`: if that equals "
     "Bob's ciphertext, your guess was right.", 20),
    ("Details", "The padding is PKCS#7: `Yes` + 13 bytes of `0x0d` (13 is 16 - 3). Send exactly one 16-byte block (32 hex "
     "digits). The oracle pads your message too, so its ciphertext has two blocks: compare only the "
     "**first 16 bytes** with Bob's ciphertext. `xor()` and `pad16()` are already in the skeleton.", 25),
]
T7_SOLUTION = """Bob's first (and only) ciphertext block is `C = E_k(pad(secret) XOR IV_bob)`. The oracle encrypts anything
we send under a known `IV_next`. Choose `X = pad("Yes") XOR IV_bob XOR IV_next`. The oracle computes
`E_k(X XOR IV_next) = E_k(pad("Yes") XOR IV_bob)`, so the first 16 bytes of its output equal Bob's ciphertext if
and only if his secret was `Yes`. Otherwise it was `No`. Repeat in each of the 20 rounds with the fresh `IV_bob` and
`IV_next` of that round.

This is a **chosen-plaintext attack**; it works because the next IV is predictable. A secure CBC implementation
uses an unpredictable (random) IV for each message."""
T7_REF = code(snip("t63_decide.py"), "python") + "\n\nThen: `python3 oracle_client.py`."

# --------------------------------------------------------------------------- Task 7
T8_CONTENT = """# Level 10 — A weak key (Task 7)

An engineer encrypted a message with AES-128-CBC and chose the key like this: **an English word** shorter
than 16 characters, with `#` signs (`0x23`) appended until the key is 16 bytes long. For example
the word `example` gives the key `example#########`. Work in `~/crypto-lab/task7/`:

* `words.txt`: an English word list; the key word is in it.
* `ciphertext.hex`, `iv.hex`: the ciphertext and the IV (hex).
* `notes.txt`: the facts. The plaintext **starts with** `This is a top secret.` (21 bytes); the rest of it is
  unknown and holds the flag.

## Your job

Write a program that tries every word of `words.txt` as a key and recovers the key, then decrypt the whole
message and submit the **flag** it contains (16 characters).

You write your own program with the OpenSSL crypto library (C with `EVP_*` and `-lcrypto`, or anything else you
like); a shell loop around `openssl enc` is possible but slow. When you save the text in a file, remember that
`echo -n` leaves out the trailing newline.

```
gcc -o findkey findkey.c -lcrypto
```
"""
T8_HINTS = [
    ("You only need one block", "The plaintext starts with `This is a top secret.`, so the first block (16 bytes) of "
     "the plaintext is `This is a top se`. Decrypt only the **first 16 bytes** of the ciphertext with each candidate key "
     "and compare. No need to decrypt it all, and no need to deal with padding.", 15),
    ("Build the key", "For a word of length `n < 16`, the key is the word followed by `16 - n` bytes `#`. In C: "
     "`memset(key, '#', 16); memcpy(key, word, n);` and strip the newline of the word first.", 15),
    ("EVP skeleton", "Use `EVP_CIPHER_CTX_new()`, `EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv)`, "
     "`EVP_CIPHER_CTX_set_padding(ctx, 0)` for the first block, `EVP_DecryptUpdate(...)`, `EVP_CIPHER_CTX_free(ctx)`. "
     "The prototype in the documentation: <https://www.openssl.org/docs/man1.1.1/man3/EVP_CipherInit.html>.", 20),
]
T8_SOLUTION = """Because the key space is just the dictionary (about 25 thousand words), the 128-bit key is worth a few
seconds of work: for each word build `word + '#' * (16 - len)`, decrypt only the first ciphertext block (padding off) and compare it with the
known plaintext `This is a top se`. When it matches you have the key; decrypting the full ciphertext with padding gives
`This is a top secret. The flag is: <flag>`.

Lesson: a cipher's key size says nothing if the key is chosen from a small, guessable set."""
T8_REF = code(snip("t7_findkey.c"), "c")


# --------------------------------------------------------------------------- assembly
def training_level(order, title, content, answer_var, hints, solution, ref, max_score, est, minimal):
    return {
        "title": title,
        "level_type": "TRAINING_LEVEL",
        "order": order,
        "estimated_duration": est,
        "minimal_possible_solve_time": minimal,
        "answer": None,
        "answer_variable_name": answer_var,
        "variant_answers": True,
        "content": content,
        "solution": solution,
        "solution_penalized": True,
        "hints": [{"title": t, "content": c, "hint_penalty": p, "order": i} for i, (t, c, p) in enumerate(hints)],
        "incorrect_answer_limit": 10,
        "max_score": max_score,
        "reference_solution": ref,
        "mitre_techniques": [],
        "expected_commands": [],
        "commands_required": False,
    }


def build():
    levels = [
        {"title": "Briefing: Eve's Evidence Locker", "level_type": "INFO_LEVEL", "order": 0,
         "estimated_duration": 5, "minimal_possible_solve_time": 1, "content": INFO},
        {"title": "Log in to your workstation", "level_type": "ACCESS_LEVEL", "order": 1,
         "estimated_duration": 5, "minimal_possible_solve_time": 1, "passkey": "start",
         "cloud_content": ACCESS_CLOUD, "local_content": ACCESS_LOCAL},
        training_level(2, "Frequency analysis", T1_CONTENT, "flag_task1", T1_HINTS, T1_SOLUTION, T1_REF, 100, 30, 10),
        training_level(3, "Ciphers and modes", T2_CONTENT, "flag_task2", T2_HINTS, T2_SOLUTION, T2_REF, 60, 10, 3),
        training_level(4, "ECB vs CBC", T3_CONTENT, "flag_task3", T3_HINTS, T3_SOLUTION, T3_REF, 100, 20, 8),
        training_level(5, "Padding", T4_CONTENT, "flag_task4", T4_HINTS, T4_SOLUTION, T4_REF, 60, 15, 5),
        training_level(6, "Error propagation", T5_CONTENT, "flag_task5", T5_HINTS, T5_SOLUTION, T5_REF, 80, 20, 6),
        training_level(7, "The reused IV", T6_CONTENT, "flag_task62", T6_HINTS, T6_SOLUTION, T6_REF, 100, 20, 5),
        training_level(8, "Predictable IV: the oracle", T7_CONTENT, "flag_task63", T7_HINTS, T7_SOLUTION, T7_REF, 150, 40, 10),
        training_level(9, "A weak key", T8_CONTENT, "flag_task7", T8_HINTS, T8_SOLUTION, T8_REF, 150, 40, 10),
    ]
    return {
        "title": "Secret-Key Encryption: Eve's Evidence Locker",
        "description": "Hands-on secret-key cryptography after the SEED Labs Secret-Key Encryption Lab: "
                       "frequency analysis, encryption modes (ECB, CBC, CFB, OFB), padding, error propagation, "
                       "and the classic IV and key-choice mistakes, including a chosen-plaintext attack on a "
                       "predictable-IV oracle. Every student gets personalised files and flags.",
        "prerequisites": ["Basic Linux command line", "Basic Python or C", "Knowledge of symmetric encryption "
                          "concepts (block cipher, key, IV) is helpful but the levels explain what you need"],
        "outcomes": ["Break a monoalphabetic cipher with frequency analysis",
                     "Use `openssl enc` with different ciphers, modes, keys and IVs",
                     "Explain why ECB leaks structure and CBC does not",
                     "Explain and observe PKCS#5 padding",
                     "Predict and exploit error propagation in CBC, CFB, OFB and ECB",
                     "Exploit IV reuse (known-plaintext) and predictable IVs (chosen-plaintext)",
                     "Write a program with the OpenSSL EVP API to search a small key space"],
        "state": "UNRELEASED",
        "show_stepper_bar": True,
        "levels": levels,
        "estimated_duration": sum(l["estimated_duration"] for l in levels),
        "variant_sandboxes": True,
    }


if __name__ == "__main__":
    out = os.path.join(REPO, "training.json")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(build(), f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("wrote", out)
