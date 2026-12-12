# vibe-coding-security-review

Skill dla agentów (Claude, Codex) do audytu bezpieczeństwa i zgodności aplikacji pisanych z pomocą AI.

## Co robi

Prowadzi agenta przez audyt krok po kroku: zakres, mapa aplikacji i powierzchni ataku, kontrola zabezpieczeń, prywatności i funkcji AI, dowody, raport, poprawki i ponowny audyt.

Obejmuje m.in. sekrety i klucze API, logowanie i uprawnienia, wstrzyknięcia, XSS, CSRF, SSRF, uploady plików, logikę biznesową, płatności, zależności, CI/CD, ryzyka LLM oraz RODO.

Najważniejsza zasada: czego nie zweryfikowano, tego nie wolno uznać za zaliczone.

## Dla kogo

Dla osób, które budują aplikacje z agentami AI, zwłaszcza bez dużego doświadczenia programistycznego, i chcą wiedzieć, co sprawdzić przed publikacją. Także dla programistów, którzy chcą uporządkować przegląd kodu wygenerowanego przez AI.

## Jak powstał

Zaczął się od krótkiej listy kontrolnej, złożonej z wiedzy zebranej z kilku źródeł. Potem ją konfrontowałem i rozbudowywałem z pomocą Claude, Gemini i ChatGPT/Codex. Przegląd pokazał, że sama lista to za mało: potrzebna jest procedura z dowodami, statusami i ponowną weryfikacją.

## Pliki

- [SKILL.md](SKILL.md): zasady i przebieg audytu.
- [references/audit-protocol.md](references/audit-protocol.md): pełny protokół (po angielsku).

## Zastrzeżenie

Audyt z pomocą AI nie gwarantuje bezpieczeństwa i nie zastępuje testów penetracyjnych ani porady prawnej.
