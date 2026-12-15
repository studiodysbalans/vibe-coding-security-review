# Vibe Coding Security Review

**EN** | [PL](#pl)

This skill helps an AI agent check the security of your app. Use it for apps you build with AI help ("vibe coding").

A skill is a set of instructions for an AI agent. This one uses the `SKILL.md` format. Claude, Codex and ChatGPT support this format. See [How to install](#how-to-install).

The skill:

- explains risks in plain language,
- shows what it checked and what it did not check,
- does not promise to find every problem.

## Status: v0.1, still being tested

**No full audit has been run from start to finish yet.** The skill still needs tweaks and testing on a larger project.

What we tested:

- The pre-scan script (`scripts/prescan.mjs`, v1.1.0) ran on made-up sample projects.
- It also ran once on a text-only copy of a small JavaScript game.
- A Python port of the script (`scripts/prescan.py`) gave the same summary and fingerprint as the Node script on one small made-up project. It has not run on a real project.
- Another AI agent tried the skill on two small projects. It rated both as HIGH risk and correctly asked for at least 5 rounds. It did not lower that number on its own. Then it hit a usage limit, before the audit itself began.

What we have not tested in real use:

- rounds 2 to 6,
- resuming a stopped audit,
- creating the report.

This skill does not replace a penetration test (a controlled attack by a specialist), legal advice or a compliance audit.

## What does the skill do?

First, it takes a quick look at your project (this is called triage). It reads the README, configuration files and the results of an automatic scan. It does not read all your code yet. Then it suggests a mode and a risk level, and explains why.

There are four modes:

| Mode | When to use it | What it checks | Can it say you are ready to publish? |
|---|---|---|---|
| `red-flag-triage` | You want a quick look, or the project is huge | Only the clearest warning signs | No |
| `change-review` | You changed some code (a diff or pull request) | Changed files and the files they directly depend on | No |
| `focused-review` | You want to check one feature, form or endpoint | That part and **everything** it depends on | No |
| `full-audit` | You ask: "Can I publish this?" | Everything you agreed on, in 4 to 6 full rounds, then fixes and a second check | Yes, but only when the audit is finished and closed |

The skill also:

- **Loads only what your project needs.** For example, a contact form does not load the payments instructions.
- **Keeps a record of checked files** (the "coverage ledger"). This lets you safely resume a stopped audit.
- **Writes a report in your language.** For each serious risk, it says what can happen, who it affects, how likely it is, whether it can be undone, how to fix it and how to check the fix.
- **Rates seriousness and certainty separately.**
- **Hides passwords and keys** in its output.
- **Clearly marks what it could not check** as `NOT VERIFIED`.

## How does it work?

1. **You agree on the scope.** What will be checked, and what stage is the project at (`START`, `IN_PROGRESS`, `PRE_RELEASE` or `LIVE`)?
2. **A script scans your files** (`scripts/prescan.mjs`). It only reads them. It needs Node 18 or newer and no other packages. If you have no Node.js, use the Python version (`scripts/prescan.py`, Python 3.8 or newer). It lists your files and flags things to check. It also records a digital fingerprint of each file and of the whole project, so changes can be spotted later.
3. **You get a summary card.** It shows the risk level (LOW to CRITICAL), the suggested mode and the expected effort. Before an expensive mode, you must confirm.
4. **The agent checks your project in rounds.** Each round looks from a different angle: access, data flow, secrets and dependencies, logic and cost, privacy and AI, and attacks. In each round, it accounts for every file in scope.
5. **You get a report, and the agent stops.** It fixes things only if you ask.

## Who is it for?

It is for solo makers and small teams who build apps with AI help. You may not have a security specialist. You may not know which questions to ask.

## When should you use it?

It is best to use it from the start of your project. You can also use it:

- at the start, to check design decisions,
- during work, to check changes,
- before release, for a full audit,
- after launch. Live apps with customer data get extra safeguards (see Limits).

## What does it cost?

**Time and tokens** (tokens are the units that measure how much the AI reads and writes).

- Each round reads everything in scope again.
- `full-audit` costs the most. `red-flag-triage` costs the least.
- The script shows only a rough size number: file bytes divided by 4. It does not show your real token use or account cost.
- The AI cannot see how much of your limit is left.

**A long audit may stop** when you run out of context or usage limit.

- The skill then saves where it stopped.
- It never marks unfinished files or rounds as checked.
- If it cannot save (read-only mode, or you said no), it shows the record in the chat. It tells you that nothing was saved to disk.

**Your attention:**

- at most two questions at the start,
- one confirmation before an expensive mode,
- one decision after the first large audit: fix, check again, or start over if that is cheaper.

## What does it change or read?

**It only reads by default.** Work on a copy of your project. The skill does not edit your files, commit changes or install anything. The script may save a file list where you choose, outside the project.

**It does not run your code.** It will not run `npm install`, builds, tests or scripts unless you clearly agree. Even then, it uses an isolated copy, never your live system.

**Sensitive files stay closed.** By default, the script does not open real `.env` files, key files, database copies, backups or upload folders. It records only their location and size. With the `--env-keys` option, it lists the names of keys, never their values.

**Warning:** the script recognises sensitive files by their name and location. It can miss a file with an unusual name. Remove real data first, or use a copy without it.

**The AI service processes the files it reads.** Keep real customer data, database copies and real passwords out of the checked copy.

**You choose where the audit record is saved:**

- in `.security-audit/` inside your project (add it to `.gitignore` yourself),
- or in a folder outside the project.

Either folder may sync to the cloud. For this reason, the record holds no passwords or personal data.

If you agree, the skill adds one line to your agent's instruction file (such as `CLAUDE.md` or `AGENTS.md`). The line tells your next session to read the record and continue.

## Limits (please read)

- **It can miss problems and raise false alarms.** An AI model reads your code, and a script searches for text patterns. Neither runs your app. A clean result does not prove your app is safe.
- **Only `full-audit` can say you are ready to publish.** Several small reviews do not add up to a full audit. They miss the links between parts of your app, attacks that cross several parts, and parts you did not choose. They may look at different versions of the code, and they skip the final check of the whole project.
- **A copy is not the live app.** The skill cannot see settings in your providers' dashboards or on your live server. It marks them `NOT VERIFIED`. If you tell it a setting, the report says the information came from you.
- **Some settings are not in the code.** For example: database access rules, storage permissions, spending limits and webhooks.
- **Tracking links between files works only for JavaScript and TypeScript.** The skill uses it to resume an audit. For other languages, the agent rechecks more files by hand.
- **Package names are only checked for whether they look real.** They are not checked against a package registry unless you provide that proof.
- **This is not legal advice.** The skill checks privacy only from the technical side. For Polish users, it refers to RODO (the Polish name for GDPR) and UODO (the Polish data protection authority).
- **The AI can be wrong.** Check each finding. Test each fix.

## What is in this repository?

- `SKILL.md`: the main rules and steps
- `references/audit-protocol.md`: the full procedure
- `references/modules/*.md`: instructions for specific features
- `references/risk-cards.md`: plain descriptions of risks
- `references/report-template.md`: the report template
- `references/coverage-ledger-template.md`: the audit record template
- `scripts/prescan.mjs`: the scanning script (Node.js)
- `scripts/prescan.py`: the same script for Python, for agents without Node.js
- `CHANGELOG.md`: what changed between versions

## How to run the script

In Windows PowerShell:

```powershell
node .\scripts\prescan.mjs C:\work\app-copy --json C:\work\audit\inventory.json
```

Without Node.js:

```powershell
python .\scripts\prescan.py C:\work\app-copy --json C:\work\audit\inventory.json
```

## How to install

The `SKILL.md` format is a shared standard. Copy this whole folder into your agent's skills folder. On Windows:

| Agent | Folder |
|---|---|
| Claude Code | `$HOME\.claude\skills\vibe-coding-security-review\` |
| ChatGPT desktop app (Codex), Codex CLI | `$HOME\.agents\skills\vibe-coding-security-review\` |
| Antigravity | `<your-project>\.agents\skills\vibe-coding-security-review\` |

The skill works in OpenAI's agent, but a usage limit stopped our run before a full audit. We have not tested it in Antigravity. See the documentation from [OpenAI](https://learn.chatgpt.com/docs/build-skills) and [Antigravity](https://antigravity.google/docs/skills).

**Gemini desktop app:** according to the author's own tests, the app rejects the whole package because of the `.mjs` file, and its sandbox has no Node.js. Google's [documentation](https://support.google.com/gemini/answer/17094296) lists `.js` as supported but does not mention `.mjs`. Before you upload, delete `scripts/prescan.mjs` and any `__pycache__` folder, and keep `scripts/prescan.py`. We have not tested this workaround.

**Other Google agents** that run in your own environment (for example Antigravity) should be able to run `scripts/prescan.mjs` with Node.js. We have not tested this either.

## Share your results

Real use will make this skill better. Tell us what happened in [Discussions, Show and tell](../../discussions/categories/show-and-tell). There is a form. Report errors in the skill itself as Issues.

We want to know:

- where the skill helped,
- where it was wrong or too heavy,
- which mode and risk level it chose,
- whether the rounds finished,
- what it marked `NOT VERIFIED`.

It is especially useful to compare how the skill read other people's projects.

Before you post:

- Describe only projects you own or have permission to check.
- Never post passwords, keys or customer data.
- Never post an unfixed weakness in someone else's live system. Tell the owner privately first.
- Remove private file paths and names where you can.

## Licence and contact

MIT licence, see [LICENSE](LICENSE). Copyright (c) 2026 Łukasz Grochólski-Grabau. Studio ÐysBalans, kontakt@dysbalans.dev

---

<a id="pl"></a>
# Vibe Coding Security Review (PL)

Ten skill pomaga agentowi AI sprawdzić bezpieczeństwo Twojej aplikacji. Używaj go do aplikacji, które tworzysz z pomocą AI („vibe coding”).

Skill to zestaw instrukcji dla agenta AI. Ten ma format `SKILL.md`. Obsługują go Claude, Codex i ChatGPT. Zobacz [Jak zainstalować?](#jak-zainstalować).

Skill:

- wyjaśnia ryzyka prostym językiem,
- pokazuje, co sprawdził, a czego nie,
- nie obiecuje, że znajdzie każdy problem.

## Status: v0.1, nadal testujemy

**Nikt jeszcze nie przeprowadził pełnego audytu od początku do końca.** Skill wymaga poprawek i testów na większym projekcie.

Co przetestowaliśmy:

- Skrypt do wstępnego skanowania (`scripts/prescan.mjs`, v1.1.0) sprawdził przykładowe, sztucznie przygotowane projekty.
- Raz sprawdził też tekstową kopię małej gry w JavaScript.
- Port skryptu w Pythonie (`scripts/prescan.py`) dał to samo podsumowanie i ten sam odcisk co skrypt w Node na jednym małym, sztucznym projekcie. Na prawdziwym projekcie jeszcze nie działał.
- Inny agent AI próbował użyć skilla na dwóch małych projektach. Ocenił ryzyko obu jako HIGH i słusznie zażądał co najmniej 5 rund. Sam nie obniżył tej liczby. Potem skończył mu się limit, zanim zaczął właściwy audyt.

Czego nie sprawdziliśmy w praktyce:

- rund od 2 do 6,
- wznawiania przerwanego audytu,
- tworzenia raportu.

Ten skill nie zastępuje testu penetracyjnego (kontrolowanego ataku przeprowadzonego przez specjalistę), porady prawnej ani audytu zgodności.

## Co robi skill?

Najpierw pobieżnie ogląda Twój projekt (to tak zwany triage). Czyta README, pliki konfiguracyjne i wyniki automatycznego skanu. Nie czyta jeszcze całego kodu. Potem proponuje tryb i poziom ryzyka oraz wyjaśnia dlaczego.

Są cztery tryby:

| Tryb | Kiedy go użyć | Co sprawdza | Czy może uznać projekt za gotowy do publikacji? |
|---|---|---|---|
| `red-flag-triage` | Chcesz szybko rzucić okiem albo projekt jest ogromny | Tylko najwyraźniejsze sygnały ostrzegawcze | Nie |
| `change-review` | Zmieniasz część kodu (diff lub pull request) | Zmienione pliki i te, od których bezpośrednio zależą | Nie |
| `focused-review` | Chcesz sprawdzić jedną funkcję, formularz lub endpoint | Ten fragment i **wszystko**, od czego zależy | Nie |
| `full-audit` | Pytasz: „Czy mogę to opublikować?” | Cały uzgodniony zakres w 4 do 6 pełnych rundach, potem poprawki i ponowne sprawdzenie | Tak, ale dopiero po zakończeniu i zamknięciu audytu |

Skill także:

- **Wczytuje tylko to, czego potrzebuje Twój projekt.** Na przykład formularz kontaktowy nie wczytuje instrukcji o płatnościach.
- **Zapisuje, które pliki sprawdził** (to tak zwany ledger pokrycia). Dzięki temu możesz bezpiecznie wznowić przerwany audyt.
- **Pisze raport w Twoim języku.** Przy każdym poważnym ryzyku podaje, co może się stać, kogo to dotyczy, jak bardzo jest to prawdopodobne, czy da się cofnąć skutki, jak to naprawić i jak sprawdzić poprawkę.
- **Osobno ocenia powagę problemu i swoją pewność.**
- **Ukrywa hasła i klucze** w tym, co wyświetla.
- **Wyraźnie oznacza to, czego nie mógł sprawdzić**, jako `NOT VERIFIED`.

## Jak to działa?

1. **Ustalacie zakres.** Co skill ma sprawdzić i na jakim etapie jest projekt (`START`, `IN_PROGRESS`, `PRE_RELEASE` lub `LIVE`)?
2. **Skrypt skanuje pliki** (`scripts/prescan.mjs`). Tylko je czyta. Wymaga Node 18 lub nowszego i żadnych dodatkowych pakietów. Jeśli nie masz Node.js, użyj wersji w Pythonie (`scripts/prescan.py`, Python 3.8 lub nowszy). Tworzy listę plików i zaznacza, co trzeba sprawdzić. Zapisuje też cyfrowy odcisk (hash) plików i całego projektu, żeby później wykryć zmiany.
3. **Dostajesz kartę z podsumowaniem.** Widzisz poziom ryzyka (od LOW do CRITICAL), proponowany tryb i przewidywany nakład. Przed drogim trybem musisz potwierdzić.
4. **Agent sprawdza projekt w rundach.** Każda runda patrzy z innej strony: dostęp, przepływ danych, sekrety i zależności, logika i koszty, prywatność i AI oraz możliwe ataki. W każdej rundzie rozlicza każdy plik z zakresu.
5. **Dostajesz raport, a agent się zatrzymuje.** Poprawia tylko na Twoją prośbę.

## Dla kogo jest ten skill?

Dla osób i małych zespołów, które budują aplikacje z pomocą AI. Możesz nie mieć specjalisty od bezpieczeństwa. Możesz nie wiedzieć, o co pytać.

## Kiedy go używać?

Najlepiej od początku projektu. Możesz go też użyć:

- na starcie, żeby sprawdzić decyzje projektowe,
- w trakcie pracy, żeby sprawdzić zmiany,
- przed publikacją, żeby zrobić pełny audyt,
- po uruchomieniu. Działające aplikacje z danymi klientów dostają dodatkowe zabezpieczenia (zobacz Ograniczenia).

## Ile to kosztuje?

**Czas i tokeny** (tokeny to jednostki, którymi mierzy się, ile AI czyta i pisze).

- Każda runda czyta cały zakres od nowa.
- `full-audit` kosztuje najwięcej, a `red-flag-triage` najmniej.
- Skrypt pokazuje tylko przybliżoną wielkość: rozmiar plików w bajtach podzielony przez 4. Nie pokazuje rzeczywistego zużycia tokenów ani kosztu na koncie.
- AI nie widzi, ile limitu Ci zostało.

**Długi audyt może się przerwać**, gdy skończy się kontekst lub limit.

- Skill zapisuje wtedy, na czym skończył.
- Nigdy nie oznacza niedokończonych plików ani rund jako sprawdzonych.
- Jeśli nie może zapisać (tryb tylko do odczytu albo brak Twojej zgody), pokazuje zapis w rozmowie. Mówi wprost, że nic nie zostało zapisane na dysku.

**Twoja uwaga:**

- najwyżej dwa pytania na początku,
- jedno potwierdzenie przed drogim trybem,
- jedna decyzja po pierwszym dużym audycie: poprawiać, sprawdzić ponownie albo zacząć od nowa, jeśli tak będzie taniej.

## Co skill czyta i zmienia?

**Domyślnie tylko czyta.** Pracuj na kopii projektu. Skill nie edytuje Twoich plików, nie commituje zmian i niczego nie instaluje. Skrypt może zapisać listę plików w miejscu, które wybierzesz poza projektem.

**Nie uruchamia Twojego kodu.** Nie uruchomi `npm install`, budowania, testów ani skryptów, jeśli wyraźnie się nie zgodzisz. Nawet wtedy użyje odizolowanej kopii, nigdy działającego systemu.

**Wrażliwe pliki zostają zamknięte.** Domyślnie skrypt nie otwiera prawdziwych plików `.env`, plików z kluczami, kopii baz danych, kopii zapasowych ani folderów z przesłanymi plikami. Zapisuje tylko, gdzie są i ile ważą. Z opcją `--env-keys` wypisuje nazwy kluczy, nigdy ich wartości.

**Uwaga:** skrypt rozpoznaje wrażliwe pliki po nazwie i położeniu. Może przeoczyć plik o nietypowej nazwie. Najpierw usuń prawdziwe dane albo użyj kopii bez nich.

**Usługa AI przetwarza pliki, które czyta.** Nie umieszczaj w sprawdzanej kopii prawdziwych danych klientów, kopii baz ani prawdziwych haseł.

**Sam wybierasz, gdzie zapisać przebieg audytu:**

- w folderze `.security-audit/` w projekcie (dopisz go samodzielnie do `.gitignore`),
- albo w folderze poza projektem.

Oba foldery mogą synchronizować się z chmurą. Dlatego zapis nie zawiera haseł ani danych osobowych.

Jeśli się zgodzisz, skill dopisze jedną linię do pliku z instrukcjami agenta (np. `CLAUDE.md` lub `AGENTS.md`). Dzięki niej kolejna sesja przeczyta zapis i wznowi pracę.

## Ograniczenia (przeczytaj)

- **Może przeoczyć problemy i zgłosić fałszywe alarmy.** Model AI czyta Twój kod, a skrypt szuka wzorców w tekście. Żadne z nich nie uruchamia aplikacji. Brak znalezisk nie dowodzi, że aplikacja jest bezpieczna.
- **Tylko `full-audit` może uznać projekt za gotowy do publikacji.** Kilka małych przeglądów nie składa się na pełny audyt. Pomijają połączenia między częściami aplikacji, ataki przechodzące przez kilka części i części, których nie wybrano. Mogą dotyczyć różnych wersji kodu i nie obejmują końcowego sprawdzenia całości.
- **Kopia to nie działająca aplikacja.** Skill nie widzi ustawień w panelach dostawców ani na Twoim serwerze. Oznacza je jako `NOT VERIFIED`. Jeśli podasz mu ustawienie, raport zaznaczy, że to informacja od Ciebie.
- **Części ustawień nie ma w kodzie.** Na przykład reguł dostępu do bazy, uprawnień do plików, limitów wydatków i webhooków.
- **Śledzenie powiązań między plikami działa tylko dla JavaScript i TypeScript.** Skill używa go przy wznawianiu audytu. Przy innych językach agent ręcznie sprawdza ponownie więcej plików.
- **Nazwy pakietów są oceniane tylko pod kątem tego, czy wyglądają wiarygodnie.** Nie są porównywane z rejestrem pakietów, chyba że dostarczysz takie potwierdzenie.
- **To nie jest porada prawna.** Skill sprawdza prywatność tylko od strony technicznej. Użytkownikom w Polsce wskazuje RODO i UODO.
- **AI może się mylić.** Sprawdź każde znalezisko. Przetestuj każdą poprawkę.

## Co jest w repozytorium?

- `SKILL.md`: główne zasady i kroki
- `references/audit-protocol.md`: pełna procedura
- `references/modules/*.md`: instrukcje dotyczące konkretnych funkcji
- `references/risk-cards.md`: proste opisy ryzyk
- `references/report-template.md`: szablon raportu
- `references/coverage-ledger-template.md`: szablon zapisu przebiegu audytu
- `scripts/prescan.mjs`: skrypt skanujący (Node.js)
- `scripts/prescan.py`: ten sam skrypt w Pythonie, dla agentów bez Node.js
- `CHANGELOG.md`: zmiany między wersjami

## Jak uruchomić skrypt?

W Windows PowerShell:

```powershell
node .\scripts\prescan.mjs C:\work\app-copy --json C:\work\audit\inventory.json
```

Bez Node.js:

```powershell
python .\scripts\prescan.py C:\work\app-copy --json C:\work\audit\inventory.json
```

## Jak zainstalować?

Format `SKILL.md` to wspólny standard. Skopiuj cały ten folder do katalogu skilli swojego agenta. Na Windows:

| Agent | Folder |
|---|---|
| Claude Code | `$HOME\.claude\skills\vibe-coding-security-review\` |
| Aplikacja ChatGPT na komputer (Codex), Codex CLI | `$HOME\.agents\skills\vibe-coding-security-review\` |
| Antigravity | `<twój-projekt>\.agents\skills\vibe-coding-security-review\` |

Skill działa w agencie OpenAI, ale limit użycia przerwał naszą próbę przed pełnym audytem. W Antigravity go nie testowaliśmy. Zobacz dokumentację [OpenAI](https://learn.chatgpt.com/docs/build-skills) i [Antigravity](https://antigravity.google/docs/skills).

**Aplikacja Gemini na komputer:** według własnych testów autora aplikacja odrzuca cały pakiet z powodu pliku `.mjs`, a jej piaskownica nie ma Node.js. [Dokumentacja](https://support.google.com/gemini/answer/17094296) Google wymienia `.js` jako obsługiwane, ale nie wspomina o `.mjs`. Przed wgraniem usuń `scripts/prescan.mjs` i ewentualny folder `__pycache__`, a zostaw `scripts/prescan.py`. Tego obejścia nie testowaliśmy.

**Inni agenci Google** uruchamiani w Twoim własnym środowisku (na przykład Antigravity) powinni móc uruchomić `scripts/prescan.mjs` w Node.js. Tego też nie testowaliśmy.

## Podziel się wynikami

Prawdziwe użycie pomoże ulepszyć skill. Opisz, co się wydarzyło, w [Discussions, Show and tell](../../discussions/categories/show-and-tell). Jest tam formularz. Błędy samego skilla zgłaszaj jako Issues.

Chcemy wiedzieć:

- w czym skill pomógł,
- gdzie się mylił albo był zbyt ciężki,
- jaki tryb i poziom ryzyka wybrał,
- czy rundy się zakończyły,
- co oznaczył jako `NOT VERIFIED`.

Szczególnie przydatne jest porównanie, jak skill odczytał cudze projekty.

Zanim coś opublikujesz:

- Opisuj tylko projekty, które należą do Ciebie albo które masz prawo sprawdzać.
- Nigdy nie publikuj haseł, kluczy ani danych klientów.
- Nigdy nie publikuj niezałatanej luki w cudzym działającym systemie. Najpierw prywatnie powiadom właściciela.
- Tam, gdzie możesz, usuń prywatne ścieżki i nazwy.

## Licencja i kontakt

Licencja MIT, zobacz [LICENSE](LICENSE). Copyright (c) 2026 Łukasz Grochólski-Grabau. Studio ÐysBalans, kontakt@dysbalans.dev
