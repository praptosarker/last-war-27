# TEJGAON COLLEGE — LAST WAR 27

Rag Day registration website for academic session **2024–25**.

## Current status
The repository contains a responsive frontend preview. The registration form is intentionally in preview mode and does **not** save or transmit student data.

## Event configuration
- Registration fee: ৳500
- Payment: manual bKash Send Money
- bKash number: 01736505146
- Academic session: 2024–25

## Before accepting real registrations
Connect a secure backend and database (for example, Supabase) to:
1. Store registration details securely.
2. Upload optional payment receipts to private storage.
3. Keep all new payments in Pending status.
4. Provide a protected admin dashboard for manual transaction verification.
5. Generate a unique QR ticket only after approval.
6. Validate QR tickets and record one-time entrance check-in to prevent duplicate use.

Do not put admin credentials, service-role keys, or private API keys in frontend code. Manual Send Money transaction IDs require manual verification; this project does not claim automatic bKash payment verification.

## Preview locally
Open `index.html` in a browser. For deployment, connect this repository to a static hosting provider. A backend is still required for live registration.
