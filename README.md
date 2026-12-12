# Vibe Coding Security Review

**EN** | [PL](#pl)

An agent skill (`SKILL.md` format, usable by Claude, Codex/GPT and other compatible AI agents) that reviews the security of apps built with AI assistance ("vibe coding"). It explains risks in plain language, separates what was verified from what was not, and never promises to catch everything.

> **Status: v0.1, needs tweaks and testing on a larger project.** `scripts/prescan.mjs` (v1.1.0, sha256 `3a9cff4bfcd84b7d79bbda8f00720706cc02437e29736093a8e1e02343a9d4a8`) was tested on synthetic sample repos and once on a text-only copy of a small JavaScript game project. One external agent run on two small projects stopped before the audit proper: triage rated both HIGH, correctly enforced the 5-round minimum, refused to silently downgrade, and then hit a usage limit. No full audit has been completed end to end; rounds 2 to 6, ledger resume and report generation are untested in real use. Not a replacement for a professional penetration test, a legal review or a compliance audit.
>
> **Status: v0.1, wymaga poprawek i testów na większym projekcie.** Pre-scan był testowany na sztucznych repo i raz na kopii tekstowej małej gry; jedno uruchomienie przez zewnętrznego agenta na dwóch małych projektach zatrzymało się przed właściwym audytem (triage poprawnie dał HIGH i wymusił 5 rund, a potem skończył się limit). Pełny audyt nie został jeszcze nigdy przeprowadzony od początku do końca.

## What it does

- Starts with a **light triage** (README, manifests, config, a static pre-scan). It does not read all the code first. It recommends a mode and a weight and explains why.
- Runs one of four **modes**:

| Mode | Use when | Covers | May judge release readiness |
|---|---|---|---|
| `red-flag-triage` | quick look, huge repo | highest-signal findings only | No |
| `change-review` | a diff or PR | changed files plus direct dependencies | No |
| `focused-review` | one feature, form or endpoint | that area with its **full** dependency map | No |
| `full-audit` | "can I publish this?" | the whole agreed scope, 4 to 6 complete rounds, then fixes and re-audit | Only after completion and closure |

- Loads **modules only for features that exist** (for example a bot-protected form does not pull in payments).
- Keeps a **coverage ledger** so a stopped audit can be resumed safely.
- Writes a report in your language with, for each significant risk: what can happen, who is affected, likelihood, reversibility, fix plan, and how to verify it. Severity and confidence are separate. Secrets are masked. `NOT VERIFIED` is shown openly.

## How it works

1. **Intake**: what exactly is audited, and at what stage (`START`, `IN_PROGRESS`, `PRE_RELEASE`, `LIVE`).
2. **Pre-scan** (`scripts/prescan.mjs`): static, read-only, Node 18+, no dependencies. Produces an inventory, hashes, a snapshot fingerprint and signals to verify.
3. **Triage card**: weight (LOW to CRITICAL, with floors), recommended mode, expected load. You confirm before an expensive mode.
4. **Run**: rounds with different lenses (access, data flow, secrets and supply chain, logic and cost, privacy and AI, adversarial). In a round, every file in scope is explicitly accounted for.
5. **Report**, then **stop**. Fixes only on request.

## For whom

Solo makers and small teams shipping apps built with AI help, who do not have a security specialist and may not know which questions to ask.

## When to use it

Ideally from the start of a project, but in practice at one of four moments: at the start (design decisions), in the middle (change reviews), before release (full audit), or after launch. Live applications with customer data get extra safeguards (see Limits).

## What it costs

- **Time and tokens.** Each round re-reads the whole scope. A `full-audit` is the most expensive mode; `red-flag-triage` is the cheapest. The pre-scan prints only a read-size index (bytes divided by 4, split by code, docs, tests, data and vendored files), not real token use or account cost. The model cannot see your remaining usage or limits and says so.
- **Interruption.** A long audit may stop when context or limits run out. It then writes a checkpoint; incomplete files or rounds are never marked as reviewed. If it cannot write (read-only environment, no consent), it shows the ledger in the chat and says plainly that no durable checkpoint exists.
- **Your attention.** At most two questions in triage, one confirmation before an expensive mode, and a decision after the first large audit (fix, re-audit, or start over if the scale of changes makes that cheaper).

## What it touches

- Read-only by default, on a local copy. It does not edit audited files, commit, or install anything. The pre-scan reads and hashes ordinary project files and may write an inventory file you choose (outside the project). It does **not** read or hash real `.env` files, key files, database dumps, backups or upload folders by default (path and size only); `--env-keys` is an opt-in that lists key names only.
- It does not run your code (no `npm install`, build, tests or package scripts) unless you explicitly opt in, in an isolated copy, never against production.
- **You choose where the ledger is saved**: `.security-audit/` in the project (ignored by the pre-scan, never committed by the skill; you add it to `.gitignore`) or a folder outside it. Either may be synced to the cloud, so it holds no secrets or personal data. With your consent it adds one line to the project's agent instruction file (`CLAUDE.md`, `AGENTS.md`, ...) telling a later session to read the ledger and resume.
- Recognition of sensitive files is a **heuristic by name and path**, not a guarantee (an oddly named data export can be missed). Give it an anonymised or data-free copy, or remove the data first.
- Files the model reads are processed by the AI service you use. Keep real customer data, database dumps and real secrets out of the audited copy.

## Limits (read this)

- It is a **static review** by a language model plus a regex pre-scan. It misses things and can raise false alarms. It does not prove the absence of problems.
- **No clearance outside `full-audit`.** Several `focused-review` runs do not add up to a full audit: seams between areas, attack chains across areas, unselected areas, different snapshots and the missing global re-audit are not covered.
- A review of a **local copy does not prove the live system** behaves the same. Provider dashboards, live headers and production settings are `NOT VERIFIED` unless you attest them, and attested items stay labelled as attested.
- The dependency graph used for resume works for JS/TS-family files only. Other languages are re-checked more broadly by hand.
- Hosted settings (row-level security in a dashboard, bucket policies, spend caps, webhooks) cannot be seen from code.
- Dependency names are checked for plausibility, not against a live registry unless you provide that evidence.
- Privacy and law: technical review only. It writes "RODO (GDPR)" for Polish users and points to UODO, but it is not legal advice.
- The model can be wrong. Treat findings as leads to verify and fixes as proposals to test.

## Files

- `SKILL.md`: rules, flow, modes, triage card
- `references/audit-protocol.md`: procedure (modes, rounds, accounting, stop and resume, reporting, closure)
- `references/modules/*.md`: feature modules
- `references/risk-cards.md`, `report-template.md`, `coverage-ledger-template.md`
- `scripts/prescan.mjs`: static pre-scan
- `CHANGELOG.md`: what changed between versions

Pre-scan on Windows PowerShell: `node .\scripts\prescan.mjs C:\work\app-copy --json C:\work\audit\inventory.json`

## Install

Copy this folder into the skills directory of your agent. Example for Claude Code on Windows PowerShell: `$HOME\.claude\skills\vibe-coding-security-review\`. For Codex and other agents use their own skills directory (see their documentation); the same skill package is expected to work, but this has not been tested here.

## Share results and feedback

This is v0.1 and it gets better with real use. Please post in [Discussions, Show and tell](../../discussions/categories/show-and-tell) (there is a form) with what you saw (bugs in the skill itself go to Issues): where the skill helped, where it was wrong or too heavy, and how it behaved on your project (mode and weight it chose, whether rounds finished, what it marked `NOT VERIFIED`). Comparing how the skill read other people's projects is especially welcome.

Rules for sharing: only describe projects you own or have permission to audit. Never post secrets, customer data or an unfixed, exploitable weakness of a live system that is not yours (tell its owner privately first). Anonymise paths and names where possible.

## License and contact

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Łukasz Grochólski-Grabau. Studio ÐysBalans, kontakt@dysbalans.dev

---

<a id="pl"></a>
# Vibe Coding Security Review (PL)

Skill agenta (format `SKILL.md`, działa z Claude, Codex/GPT i innymi zgodnymi agentami AI) do przeglądu bezpieczeństwa aplikacji tworzonych z pomocą AI („vibe coding”). Tłumaczy ryzyka prostym językiem, oddziela to, co sprawdzone, od tego, czego nie sprawdzono, i nie obiecuje, że wyłapie wszystko.

> Status: propozycja do oceny. `scripts/prescan.mjs` (v1.1.0) testowano na sztucznych repo i raz na kopii tekstowej małego projektu gry w JavaScript (bez systemu produkcyjnego i bez danych klientów); pełnej procedury audytu nie przeprowadzono od początku do końca. To nie zastępuje testu penetracyjnego, opinii prawnika ani audytu zgodności.

## Co robi

- Zaczyna od **lekkiego triage** (README, manifesty, konfiguracja, statyczny pre-scan). Nie czyta od razu całego kodu. Rekomenduje tryb i wagę oraz uzasadnia wybór.
- Działa w jednym z czterech **trybów**:

| Tryb | Kiedy | Zakres | Ocena gotowości do publikacji |
|---|---|---|---|
| `red-flag-triage` | szybki rzut oka, ogromne repo | tylko najmocniejsze sygnały | Nie |
| `change-review` | diff lub PR | zmienione pliki i bezpośrednie zależności | Nie |
| `focused-review` | jedna funkcja, formularz, endpoint | ten obszar z **pełną** mapą zależności | Nie |
| `full-audit` | „czy mogę to opublikować?” | cały uzgodniony zakres, 4 do 6 pełnych rund, potem poprawki i re-audyt | Tylko po zakończeniu i zamknięciu |

- Ładuje **moduły tylko dla funkcji, które istnieją** (np. formularz z ochroną przed botami nie ściąga modułu płatności).
- Prowadzi **ledger pokrycia**, dzięki któremu przerwany audyt można bezpiecznie wznowić.
- Pisze raport w Twoim języku. Przy każdym istotnym ryzyku: co może się stać, kogo dotyczy, prawdopodobieństwo, odwracalność, plan naprawy, jak to zweryfikować. Waga i pewność są oceniane osobno, sekrety są maskowane, a `NOT VERIFIED` pokazane wprost.

## Jak działa

1. **Intake**: co dokładnie jest audytowane i na jakim etapie (`START`, `IN_PROGRESS`, `PRE_RELEASE`, `LIVE`).
2. **Pre-scan** (`scripts/prescan.mjs`): statyczny, tylko do odczytu, Node 18+, bez zależności. Daje inwentarz, hashe, odcisk wersji i sygnały do weryfikacji.
3. **Karta triage**: waga (LOW do CRITICAL, z dolnymi progami), rekomendowany tryb, oczekiwany koszt. Przed drogim trybem potwierdzasz.
4. **Przebieg**: rundy z różnymi soczewkami (dostęp, przepływ danych, sekrety i łańcuch dostaw, logika i koszty, prywatność i AI, adversarial). W rundzie każdy plik z zakresu jest jawnie rozliczony.
5. **Raport**, potem **stop**. Poprawki tylko na życzenie.

## Dla kogo

Dla osób i małych zespołów, które wypuszczają aplikacje zbudowane z pomocą AI, nie mają specjalisty od bezpieczeństwa i mogą nie wiedzieć, o co pytać.

## Kiedy używać

Najlepiej od początku projektu, ale w praktyce w jednym z czterech momentów: na starcie (decyzje projektowe), w środku (przeglądy zmian), przed publikacją (pełny audyt) albo po uruchomieniu. Aplikacje działające, z danymi klientów, dostają dodatkowe zabezpieczenia (zob. Ograniczenia).

## Ile kosztuje

- **Czas i tokeny.** Każda runda czyta cały zakres od nowa. `full-audit` jest najdroższy, `red-flag-triage` najtańszy. Pre-scan podaje tylko wskaźnik rozmiaru odczytu (bajty podzielone przez 4, z podziałem na kod, dokumentację, testy, dane i pliki zewnętrzne), a nie rzeczywiste zużycie tokenów ani koszt konta. Model nie widzi Twojego pozostałego limitu i mówi o tym wprost.
- **Przerwanie.** Długi audyt może stanąć, gdy skończy się kontekst lub limit. Wtedy zapisuje checkpoint, a niedokończone pliki i rundy nigdy nie są oznaczane jako sprawdzone. Jeśli nie może zapisać (tryb tylko do odczytu, brak zgody), pokazuje ledger w rozmowie i mówi wprost, że trwałego checkpointu nie ma.
- **Twoja uwaga.** Maksymalnie dwa pytania w triage, jedno potwierdzenie przed drogim trybem i decyzja po pierwszym dużym audycie (poprawiać, robić re-audyt, albo zacząć od zera, jeśli skala zmian to uzasadnia).

## Czego dotyka

- Domyślnie tylko odczyt, na lokalnej kopii. Nie edytuje audytowanych plików, nie commituje, nic nie instaluje. Pre-scan czyta i hashuje zwykłe pliki projektu i może zapisać plik inwentarza w wybranym przez Ciebie miejscu (poza projektem). Domyślnie **nie** czyta ani nie hashuje prawdziwych plików `.env`, kluczy, zrzutów baz, backupów i folderów uploadów (tylko ścieżka i rozmiar); `--env-keys` to opcja, która wypisuje wyłącznie nazwy kluczy.
- Nie uruchamia Twojego kodu (bez `npm install`, builda, testów i skryptów pakietów), chyba że wyraźnie wyrazisz zgodę, w izolowanej kopii i nigdy na produkcji.
- **Miejsce zapisu ledgera wybierasz Ty**: `.security-audit/` w projekcie (pre-scan go ignoruje, skill go nie commituje, `.gitignore` dopisujesz Ty) albo folder poza projektem. Oba mogą być synchronizowane z chmurą, więc ledger nie zawiera sekretów ani danych osobowych. Za Twoją zgodą skill dopisuje jedną linię do głównego pliku instrukcji projektu (`CLAUDE.md`, `AGENTS.md` itd.), żeby kolejna sesja wiedziała, że ma przeczytać ledger i wznowić audyt.
- Rozpoznawanie plików wrażliwych to **heurystyka po nazwie i ścieżce**, a nie gwarancja (nietypowo nazwany eksport danych może zostać przeoczony). Podaj kopię zanonimizowaną lub bez danych albo najpierw usuń dane.
- Pliki, które model czyta, są przetwarzane przez usługę AI, z której korzystasz. Prawdziwe dane klientów, zrzuty baz i prawdziwe sekrety trzymaj poza audytowaną kopią.

## Ograniczenia (przeczytaj)

- To **statyczny przegląd** wykonany przez model językowy plus pre-scan oparty na wyrażeniach regularnych. Coś przeoczy i może zgłosić fałszywy alarm. Nie dowodzi braku problemów.
- **Żadnej oceny gotowości poza `full-audit`.** Kilka `focused-review` nie składa się na pełny audyt: nie obejmuje styków między obszarami, łańcuchów ataku przez kilka obszarów, nieobjętych obszarów, różnych wersji kodu ani globalnego re-audytu.
- Przegląd **lokalnej kopii nie dowodzi, że działająca aplikacja zachowuje się tak samo.** Ustawienia w panelach dostawców, nagłówki na żywo i ustawienia produkcyjne to `NOT VERIFIED`, dopóki ich nie zadeklarujesz, a zadeklarowane pozostają oznaczone jako zadeklarowane.
- Graf zależności używany przy wznawianiu działa tylko dla rodziny JS/TS. Inne języki są sprawdzane ponownie szerzej, ręcznie.
- Ustawień po stronie dostawców (reguły dostępu do wierszy w panelu, polityki bucketów, limity wydatków, webhooki) nie widać z kodu.
- Nazwy zależności są sprawdzane pod kątem wiarygodności, ale nie w żywym rejestrze, chyba że dostarczysz taki dowód.
- Prywatność i prawo: tylko przegląd techniczny. Skill pisze „RODO (GDPR)” i wskazuje UODO, ale to nie jest porada prawna.
- Model może się mylić. Znaleziska traktuj jako tropy do weryfikacji, a poprawki jako propozycje do przetestowania.

## Pliki

- `SKILL.md`: zasady, przebieg, tryby, karta triage
- `references/audit-protocol.md`: procedura (tryby, rundy, rozliczanie, stop i wznowienie, raport, zamknięcie)
- `references/modules/*.md`: moduły funkcji
- `references/risk-cards.md`, `report-template.md`, `coverage-ledger-template.md`
- `scripts/prescan.mjs`: statyczny pre-scan
- `CHANGELOG.md`: zmiany między wersjami

Pre-scan w Windows PowerShell: `node .\scripts\prescan.mjs C:\work\app-copy --json C:\work\audit\inventory.json`

## Instalacja

Skopiuj ten folder do katalogu skilli swojego agenta. Przykład dla Claude Code w PowerShell: `$HOME\.claude\skills\vibe-coding-security-review\`. Dla Codex i innych agentów użyj ich katalogu skilli (zob. dokumentacja); ten sam pakiet powinien działać, ale tego tu nie testowano.

## Dziel się wynikami i uwagami

To wersja v0.1 i będzie lepsza dzięki prawdziwemu użyciu. Napisz w [Discussions, Show and tell](../../discussions/categories/show-and-tell) (jest formularz) z tym, co zobaczyłeś (błędy samego skilla zgłaszaj jako Issues): gdzie skill pomógł, gdzie się mylił lub był zbyt ciężki i jak zachował się na Twoim projekcie (jaki tryb i wagę wybrał, czy rundy się skończyły, co oznaczył jako `NOT VERIFIED`). Szczególnie mile widziane jest porównanie, jak skill odczytał cudze projekty.

Zasady: opisuj tylko projekty, które są Twoje albo masz zgodę na ich audyt. Nigdy nie publikuj sekretów, danych klientów ani niezałatanej, możliwej do wykorzystania luki w cudzym działającym systemie (najpierw powiadom właściciela prywatnie). Tam, gdzie się da, zanonimizuj ścieżki i nazwy.

## Licencja i kontakt

MIT, zob. [LICENSE](LICENSE). Copyright (c) 2026 Łukasz Grochólski-Grabau. Studio ÐysBalans, kontakt@dysbalans.dev
