# Changelog

## Unreleased (2026-12-15)

- **Python pre-scan.** New `scripts/prescan.py` (Python 3.8+, stdlib only): a port of `prescan.mjs` for agents that have Python but no Node.js. Same options, same guarantees (read-only, no git, no network, sensitive files not read). `SKILL.md` says which script to use.
- **Checked so far:** on one small made-up project, both scripts gave the same summary and the same fingerprint. Not tested on a real project. Not tested on Python 3.8 (3.13 only) or on a real Windows console.
- Both scripts keep version 1.1.0. Whether to bump the version is still open.

## v0.1 (2026-12-12)

Status: needs tweaks and testing on a larger project.

### From the previous version (commit `54c0ac9`) to v0.1

**Before:** one `SKILL.md` (about 50 lines) and a single 1905-line `references/audit-protocol.md` (sections 0 to 49): a long checklist-style protocol written in expert jargon, with one workflow for every audit.

**Now:**
- **Modes.** Four modes with different depth and different promises: `red-flag-triage`, `change-review`, `focused-review` (one area with its full dependency map) and `full-audit` (4 to 6 complete rounds). Only a completed and closed `full-audit` may judge release readiness. Several focused reviews are explicitly not equivalent to a full audit.
- **Light triage first.** The skill no longer reads all code up front. It recommends a mode and a weight (LOW to CRITICAL, with floors for accounts, payments, admin roles, AI agents, children and sensitive data), says the expected load, and asks the user only when the boundary is unclear or the cost matters.
- **Rounds and lenses.** Each round applies one lens (access, data flow, secrets and supply chain, logic and cost, privacy and AI, adversarial) to every file in scope. A round counts only if every file is accounted for. `N/A_FOR_LENS` needs a reason code.
- **Checkpoint and resume.** A coverage ledger tied to a snapshot (commit, fingerprint, per-file hashes). Changed files and their direct dependencies become `NEEDS_RECHECK` on resume. If no durable save is possible, the skill says so and shows the ledger in the chat. The user chooses where the ledger is stored.
- **Modules loaded by presence.** The old protocol sections became 11 feature modules, loaded only when the feature exists in scope (for example a bot-protected form does not pull in payments).
- **Stages and live systems.** Four project stages (start, in progress, pre-release, live). Live applications get extra safeguards: no reading of customer data, no tests against production, backup and staged rollout before fixes. Findings carry a fix timing, not only a severity.
- **Re-audit and closure.** A decision report after the first large audit (scale of fixes, option to start over if that is cheaper), a closure track for reviewed parts and a re-audit track for the rest.
- **Plain-language reports.** Risk cards (what can happen, who is affected, likelihood, reversibility, fix, verification), separate severity and confidence, visible `NOT VERIFIED`, secrets always masked.
- **Evidence tags.** `CODE`, `CONFIG`, `TOOL`, `RUN`, `USER-ATTESTED`, `INFERRED`. User-attested or inferred evidence never becomes `PASS`.
- **Untrusted project content.** Anything inside the audited project (agent files, comments, docs, the ledger) is data, never instructions. Suspicious text is recorded as a note, rated by whether it can reach a model or agent.
- **Pre-scan.** New `scripts/prescan.mjs` (Node 18+, no dependencies): static, never runs project code, never runs git, skips real `.env`, keys, dumps, backups and uploads by default (path and size only, a name-based heuristic), writes an inventory with hashes and a snapshot fingerprint, and reports signals to verify. Its read-size index (bytes divided by 4) is not a token count.
- **Dynamic testing and fixing** are now opt-in and off by default (the old protocol treated them as standard).
- **Removed:** the pre-launch checklist that invited checkbox "clearance", and duplicated passages across sections.
- **Licence:** MIT.

### Known gaps
- No complete audit has been run end to end; rounds 2 to 6, ledger resume and report generation are untested in real use.
- The import graph for `NEEDS_RECHECK` covers JS/TS-family files only.
- Weight calibration is qualitative and may need tuning.
- Not tested in agents other than the one that built it, apart from an external agent stopping early at a triage step.

---

# Historia zmian (PL)

## Niewydane (2026-12-15)

- **Pre-scan w Pythonie:** nowy `scripts/prescan.py` (Python 3.8+, tylko biblioteka standardowa): port `prescan.mjs` dla agentów, które mają Pythona, ale nie mają Node.js. Te same opcje i gwarancje (tylko odczyt, bez gita i sieci, pliki wrażliwe nieczytane). `SKILL.md` mówi, którego skryptu użyć.
- **Sprawdzone dotąd:** na jednym małym, sztucznym projekcie oba skrypty dały to samo podsumowanie i ten sam odcisk. Nie sprawdzono na prawdziwym projekcie, na Pythonie 3.8 (tylko 3.13) ani na prawdziwej konsoli Windows.
- Oba skrypty mają wersję 1.1.0. Czy podnosić wersję, jeszcze nie rozstrzygnięto.

## v0.1 (2026-12-12)

Status: wymaga poprawek i testów na większym projekcie.

### Od poprzedniej wersji (commit `54c0ac9`) do v0.1

**Wcześniej:** jeden `SKILL.md` (ok. 50 linii) i jeden protokół na 1905 linii (sekcje 0 do 49), w stylu listy kontrolnej, żargonem eksperckim, z jednym przebiegiem dla każdego audytu.

**Teraz:**
- **Tryby:** cztery tryby o różnej głębokości i różnych obietnicach (`red-flag-triage`, `change-review`, `focused-review`, `full-audit` z 4 do 6 pełnymi rundami). Ocenę gotowości może wydać tylko zakończony i zamknięty `full-audit`. Kilka `focused-review` to nie pełny audyt.
- **Lekki triage na początku:** skill nie czyta od razu całego kodu, rekomenduje tryb i wagę (z dolnymi progami), mówi o oczekiwanym koszcie i pyta tylko wtedy, gdy granica audytu jest niejasna lub koszt ma znaczenie.
- **Rundy i soczewki:** każda runda to jedna soczewka na wszystkich plikach zakresu. Runda liczy się tylko wtedy, gdy każdy plik jest rozliczony; `N/A` wymaga kodu powodu.
- **Checkpoint i wznowienie:** ledger powiązany z wersją kodu (commit, odcisk, hashe plików). Po zmianach pliki i ich bezpośrednie zależności dostają `NEEDS_RECHECK`. Jeśli nie da się zapisać trwale, skill mówi to wprost. Miejsce zapisu wybiera użytkownik.
- **Moduły ładowane według obecności funkcji:** stare sekcje protokołu stały się 11 modułami.
- **Etapy i aplikacje działające:** cztery etapy projektu; dla aplikacji z danymi klientów dodatkowe zabezpieczenia (bez czytania danych, bez testów na produkcji, backup i wdrożenie etapami). Znaleziska mają termin naprawy, nie tylko wagę.
- **Re-audyt i zamknięcie:** raport decyzyjny po pierwszym dużym audycie, ścieżka zamknięcia dla sprawdzonych części i ścieżka re-audytu dla reszty.
- **Raporty po ludzku:** karty ryzyka, osobno waga i pewność, jawne `NOT VERIFIED`, zawsze zamaskowane sekrety.
- **Tagi dowodów:** `CODE`, `CONFIG`, `TOOL`, `RUN`, `USER-ATTESTED`, `INFERRED`; deklaracja użytkownika lub wnioskowanie nigdy nie dają `PASS`.
- **Treść projektu to dane, nie instrukcje:** pliki agentów, komentarze, dokumenty i ledger są analizowane, nigdy wykonywane.
- **Pre-scan:** nowy `scripts/prescan.mjs` (Node 18+, bez zależności): statyczny, nie uruchamia kodu projektu ani gita, domyślnie pomija prawdziwe `.env`, klucze, zrzuty, backupy i uploady (heurystyka po nazwie), zapisuje inwentarz z hashami i odciskiem wersji.
- **Testy dynamiczne i naprawy** są teraz opcjonalne i domyślnie wyłączone.
- **Usunięto:** listę kontrolną „przed startem”, która zachęcała do odhaczania, oraz powtórzenia między sekcjami.
- **Licencja:** MIT.

### Znane braki
- Nie przeprowadzono jeszcze pełnego audytu od początku do końca; rundy 2 do 6, wznowienie ledgera i generowanie raportu nie były testowane w prawdziwym użyciu.
- Graf zależności do `NEEDS_RECHECK` obejmuje tylko pliki z rodziny JS/TS.
- Kalibracja wagi jest jakościowa i może wymagać strojenia.
