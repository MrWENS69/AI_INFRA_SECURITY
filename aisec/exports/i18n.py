"""The words of the report in another language (#419).

English is written in the code, where a reader of the code expects it. A language file (``aisec/data/report_<lang>.json``)
maps each English sentence of the report to its translation: it is the one place of the repository where another
language is written. What is translated is what the report itself says (its title, its sections, the severity
levels, the headings and labels). The text of a finding is written in English by the rules and the scanners, and is
shown as it is: the report says so.

A sentence with values is written with named places (``"{count} input(s) could not be read"``); the caller gives the
values already escaped for where they go. A translation keeps the same places and the same marks of emphasis.
"""
from __future__ import annotations

import json
from importlib import resources

LANGUAGES = ("en", "fr")
# shown under the title of a translated report; an English report has nothing to say about it
NOT_TRANSLATED = ("The text of the findings (title, description, reasons for the priority, fix) is written in English "
                  "by the rules and the scanners: it is not translated.")


class Words:
    """``w("Executive summary")`` -> the sentence in the language of the report."""

    def __init__(self, lang: str | None = "en"):
        lang = (lang or "en").lower()
        if lang not in LANGUAGES:
            raise ValueError(f"the report is written in {' or '.join(LANGUAGES)}, not {lang!r}")
        self.lang = lang
        self.table: dict[str, str] = {} if lang == "en" else json.loads(
            resources.files("aisec").joinpath(f"data/report_{lang}.json").read_text(encoding="utf-8"))
        self.missing: set[str] = set()         # sentences asked for that the language file does not hold

    def __call__(self, text: str, **values) -> str:
        if self.lang != "en" and text not in self.table:
            self.missing.add(text)
        out = self.table.get(text, text)
        return out.format(**values) if values else out

    def severity(self, label: str) -> str:
        """The name of a severity level, as shown ("critical" -> "critique"). The level itself stays the English
        word everywhere a machine reads it (the JSON summary, the class of a badge)."""
        return self(str(label))

    @property
    def note(self) -> str:
        """What a translated report says of what it does not translate; nothing in English."""
        return "" if self.lang == "en" else self(NOT_TRANSLATED)
