# PQF – Secure Faxing for Offline PCs

PQF is a program for **encrypted communication over Telefax**.
It is designed for situations where email, the Internet, and cloud
services should not be used – for example between government agencies,
research institutions, or companies that exchange particularly sensitive
data.

PQF protects your messages with **post-quantum cryptography**. This
means: even computers that will be far more powerful in the future with
quantum computers should not be able to decrypt your messages.

## 1. What PQF can do – and what it cannot

**PQF protects:**
- The **confidentiality** of your messages (nobody can read along).
- The **integrity** of your messages (nobody can change them unnoticed).
- Your data **in the long term** – also against future quantum computers.

**PQF does not protect:**
- If your **computer is already compromised** (e.g. by viruses or
  keyloggers), PQF cannot help.
- If your **passphrase** or your **YubiKey** is stolen.
- If **scanning (OCR)** produces errors – PQF detects many errors
  automatically (CRC check), but not all.

**In short:** PQF is only as secure as your **offline environment**,
your **passphrase**, and your **YubiKey** – no more and no less.

## 2. What you need

- An **offline PC** (no Internet, no network) with PQF.
- A **Fax machine** and a printer with a scanner.
- A **YubiKey** (hardware security key) for signing public keys.
- **yubicrypt** (the sibling program of PQF) for signing and verifying
  public keys.
- A **strong passphrase** (at least 15 characters) for the PQF vault.

## 3. The right workflow – step by step

### Step 1: Generate keys (once)

1. Start PQF.
2. Click **Init**, enter a name (e.g. `alice`).
3. PQF generates a key pair:
   - **Private key** (stays secret in PQF).
   - **Public key** (is shared).
4. Copy the **public key** and save it as a file.

### Step 2: Sign the public key (with yubicrypt)

**Important:** The public key must be signed so that the recipient can
be sure it really comes from you. yubicrypt does this with your YubiKey.

1. Start yubicrypt.
2. Paste the **public key** (PEM text) into the text field.
3. Enter your **PIN** and click **Sign**.
4. yubicrypt appends a **signature block** to the public key.
5. Save the result.

### Step 3: Hand over the public key

Pass the **signed public key** to your partner(s)

### Step 4: Verify and import the public key

1. Start yubicrypt.
2. Paste the **signed public key** into the text field.
3. Click **Verify**.
4. yubicrypt shows an **identicon** (a colored pattern).
5. Compare the identicon with the one your partner told you.
6. If the identicon matches: **signature is valid.**
7. Copy the **PEM part** (without the signature block) into PQF:
   click **Add**, enter a name, paste the PEM, click **Add**.

**Done!** The public key is now securely imported.

### Step 5: Encrypt a message and fax it

1. Type or paste the message into PQF.
2. Optional: click **Pad** to pad the message to 1024 bytes (makes the
   transmission more robust against OCR errors).
3. Click **Encrypt**, select the recipient.
4. PQF shows the **encrypted text** (AZ encoding with 4-character
   groups).
5. **Copy/paste** the document into your word processor and set it
   to 14 pt while using a mono spaced font.
6. **Print this text and fax it**.

![PQF](img/1.png)

![PQF](img/2.png)

### Step 6: Receive and decrypt a message

1. **Scan** the faxed text (OCR) and paste it into PQF.
2. Click **Decrypt**.
3. PQF decrypts the message.
4. If the message was padded: click **Unpad**.
5. The plaintext message appears.

## 4. Why the yubicrypt signature is so important

Imagine someone intercepts your public key and replaces it with their
own. Your partner would then encrypt messages to the attacker – not to
you. The **yubicrypt signature** prevents this:

- The YubiKey is a **physical device** that cannot be copied.
- The signature is **bound to the public key**.
- The recipient can **verify** with yubicrypt whether the public key
  really comes from you.

**Rule:** Import a public key **only** if the yubicrypt signature is
valid and the identicon matches the one you know.

## 5. PQF in 5 minutes

A quick overview for first-time users:

1. **Init** – create an identity (name + passphrase).
2. **Export** – copy your public key.
3. **yubicrypt → Sign** – sign the public key with your YubiKey.
4. **Hand over** the signed public key to your partner.
5. **Partner: yubicrypt → Verify** – check the signature and identicon.
6. **Partner: PQF → Add** – import the PEM part of the public key.
7. **Write message → Pad (optional) → Encrypt** – PQF outputs AZ text.
8. **Print & fax** the AZ text.
9. **Partner: scan → paste → Decrypt → Unpad** – message appears.

That's it. The rest of this document explains the details and answers
common questions.

## 6. Frequently asked questions

**Question: Can I use PQF with email?**
Answer: Yes, but PQF is designed for offline operation. If you use
email, you lose most of the security benefits (email servers, gateways,
cloud).

**Question: What happens if I forget my passphrase?**
Answer: The vault cannot be recovered. Keep the passphrase safe – but
not on the same computer.

**Question: Why does the encrypted text appear in 4-character groups?**
Answer: That is the **AZ encoding**. It is optimized for fax and OCR:
each group consists of 4 characters that are easy to recognize and
correct. The CRC check at the end detects transmission errors.

**Question: What is an identicon?**
Answer: A colored pattern calculated from the public key. If two people
see the same identicon, the public key is identical. The identicon is
like a **fingerprint** of the key.

**Question: Can I use PQF on a computer with internet?**
Answer: Technically yes, but you lose the security benefits. PQF is
designed for **offline PCs**.

**Question: Why is the private key smaller than the public key?**
Answer: The private key is only a 32-byte **seed**. All other components
of the ML-KEM-768 key are derived from it deterministically. The public
key is larger (1184 bytes) because it contains the full encapsulation
key structure. This is by design, not a bug.

**Question: Do I have to pad every message?**
Answer: No. Padding is optional. It makes the transmission more robust
against OCR errors and hides the exact message length. For short
messages, padding is recommended.

**Question: Can I use PQF without a YubiKey?**
Answer: Technically yes, but then you cannot sign public keys. Without
a signature, you cannot verify that a public key really comes from your
partner. For productive use, a YubiKey is strongly recommended.


## 7. Security notes

- **Stay offline:** The PQF PC must **not** be connected to the
  Internet.
- **Keep the passphrase secret:** Nobody except you may know the
  passphrase.
- **Store the YubiKey safely:** The YubiKey is your trust anchor.
- **Dispose of Fax printouts securely:** Printouts contain encrypted
  text – but even that should not fall into the wrong hands.
- **Update regularly:** Check whether new versions of PQF and
  yubicrypt are available.
- **Import public keys only when signed:** Without a yubicrypt
  signature, you should not accept any public key.

## 8. Glossary

- **ML-KEM-768:** A post-quantum key encapsulation mechanism standardized
  by NIST (FIPS 203). It is resistant to attacks by quantum computers.
- **AES-GCM:** A symmetric authenticated encryption algorithm. It
  provides both confidentiality and integrity.
- **Argon2id:** A memory-hard password-based key derivation function.
  It makes brute-force attacks on passphrases expensive.
- **AZ encoding:** A character encoding optimized for Telefax and OCR. Each
  byte is represented by two characters; characters are grouped in
  4-character blocks for easier recognition.
- **CRC (Cyclic Redundancy Check):** A checksum that detects
  transmission errors. PQF appends a CRC to the AZ-encoded text.
- **Identicon:** A colored pattern derived from a public key. It serves
  as a visual fingerprint for comparing keys.
- **YubiKey:** A hardware security key that stores private keys and
  performs cryptographic operations (e.g. signing).
- **PEM:** A text format for storing cryptographic keys and
  certificates (Base64 with `-----BEGIN ...-----` headers).
- **Vault:** The encrypted storage file in PQF that holds your
  identities and peers.
- **Passphrase:** The secret word or sentence that unlocks the vault.
- **Offline PC:** A computer that is not connected to any network.
- **OCR (Optical Character Recognition):** Software that converts
  scanned text (e.g. from a Fax printout) back into digital text.
- **Post-quantum cryptography:** Cryptographic algorithms designed to
  resist attacks by quantum computers.
- **HNDL (Harvest Now, Decrypt Later):** An attack where encrypted data
  is captured today and decrypted later with future quantum computers.
  Post-quantum cryptography protects against this.

If you use PQF on a regular basis consider a small donation in crypto currencies or buy me a coffee.     
```
BTC: bc1qm0e7r94ht60tu7zuewf0ftl3td0xc700rvcagn
Nym: n1f0r6zzu5hgh4rprk2v2gqcyr0f5fr84zv69d3x          
```
<a href="https://www.buymeacoffee.com/Ch1ffr3punk" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/default-yellow.png" alt="Buy Me A Coffee" height="41" width="174"></a>

