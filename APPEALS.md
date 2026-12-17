# Appeals

TrustStile gives agents a risk opinion **before** they pay. Opinions can be wrong. If your wallet or service was flagged by mistake, tell us and we will review it.

## How to appeal

[Open an appeal issue](https://github.com/bklee-droid/truststile/issues/new?template=appeal.yml) with:

1. **The wallet or domain** that was flagged (e.g. `eip155:8453:0x...` or `api.example.com`).
2. **The reason shown** in the TrustStile answer (copy the `reasons` lines).
3. **Who you are**: the service URL that is paid to this wallet.
4. **Proof that the wallet is yours** (recommended): sign this message with the wallet and paste the signature:
   `TrustStile appeal for <wallet> on <date>`
   Do **not** paste private keys or seed phrases. We will never ask for them.

Appeals are public GitHub issues. If you need to share something private, say so in the issue and we will give you a private contact.

## What happens next

- We aim to reply within **3 business days**.
- If the flag was wrong, we can:
  - mark the wallet as **verified** (new-wallet penalties stop applying), and/or
  - **clear** earlier community block votes (new votes still count).
- If the flag was right (for example, a confirmed scam report), we explain why and close the appeal.

## What we cannot do

- Remove entries from third-party security blacklists. We will point you to the list owner.
- Change another developer's own blocklist. Developers can always block any payee for themselves.
