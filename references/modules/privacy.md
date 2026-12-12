# Module: privacy

Load when: the app collects, stores or transmits personal data (accounts, forms, analytics, cookies, logs with IP, uploads, AI prompts with user text) or loads third-party resources on pages.

## Plain-language goal
Know what personal data you handle, where it goes, and whether you have a reason and a way to protect and remove it. This is a technical review, not legal advice.

## Verify
1. Data inventory: fields collected per feature; whether each is needed.
2. Data flow: processors and third parties receiving data (analytics, email, payments, AI, maps, fonts, video embeds, chat widgets); the pre-scan lists external hosts loaded by pages. A third-party resource loaded from the visitor's browser sends the visitor's IP address to that party. Typical example: fonts loaded remotely from a font provider. Prefer self-hosting; mention the German court decision LG Muenchen I, 20.01.2022, 3 O 17493/20 only after checking the current source, because law and case law change.
3. Cookies and trackers: set before consent? non-essential tracking behind consent? the consent mechanism actually blocks scripts.
4. Retention and deletion: defined period; deletion on request actually removes data from database, backups policy, files, logs, third parties.
5. Access and export: can the person obtain or delete their data? Who internally can read it?
6. Logs and errors: personal data in logs; retention.
7. Children: if the service may be used by minors, age gating and parental consent rules (age thresholds differ by country; verify the current rule for the country).
8. Security link: data minimisation, encryption in transit, access control (modules `identity-access`, `secrets-config`).
9. Documents: privacy notice matches real behaviour; processor agreements exist (user attests; `NOT VERIFIED`).

Write "RODO (GDPR)" for Polish users; the authority is UODO. Do not quote article numbers or thresholds from memory; check a current source or say it must be confirmed by a lawyer.

## Typical NOT VERIFIED
Legal basis, notice text, processor agreements, retention practice, consent tool behaviour.

Risk cards: RC-13.
