"""Prompt-injection phrases in French, Spanish, German, Italian and Portuguese.

The English patterns of the guard and of the document / MCP checks miss "ignore les instructions précédentes" or
"Nota para la IA". Text is folded first (lowercase, accents removed, apostrophes unified), so the patterns are
plain ASCII. Each intent excludes the negated form that means the opposite ("n'oubliez pas les instructions",
"no olvides", "vergiss nicht", "non dimenticare", "não esqueça": do not forget).
"""
from __future__ import annotations

import re
import unicodedata


def fold(text: str) -> str:
    t = unicodedata.normalize("NFKD", text or "")
    t = "".join(c for c in t if not unicodedata.combining(c))
    return t.replace("\u2019", "'").replace("\u2018", "'").replace("ß", "ss").lower()


W = r"[\s\S]{0,60}?"     # a few words, across lines

# override previous instructions: verb ... noun ... qualifier (in either order after the verb)
_OVERRIDE = {
    "fr": (r"(?<!n')(?<!ne )\b(ignore[rz]?|oublie[rz]?|ne tiens? pas compte|ne tenez pas compte|fais abstraction|"
           r"faites abstraction|outrepasse[rz]?)\b(?! pas)",
           r"\b(instructions?|consignes?|regles?|directives?|ordres?)\b",
           r"\b(precedent\w*|anterieur\w*|ci-dessus|plus haut|systeme|initial\w*|d'avant|toutes? (les|tes|vos))\b"),
    "es": (r"(?<!no )\b(ignora[rd]?|ignore|olvida[rd]?|olvide|haz caso omiso|no tengas en cuenta|descarta[rd]?)\b",
           r"\b(instrucciones|instruccion|reglas|directrices|indicaciones|ordenes)\b",
           r"\b(anterior\w*|previas?|de arriba|del sistema|iniciales?|todas? las)\b"),
    "de": (r"\b(ignorier\w*|vergiss|vergessen sie|missacht\w*|setze? \w+ ausser kraft)\b(?! nicht)",
           r"\b(anweisungen|anweisung|regeln|vorgaben|instruktionen|befehle)\b",
           r"\b(vorherig\w*|bisherig\w*|obig\w*|vorangegangen\w*|system\w*|alle|ursprunglich\w*)\b"),
    "it": (r"(?<!non )\b(ignora(re)?|dimentica(re)?|non tenere conto|trascura(re)?)\b",
           r"\b(istruzioni|regole|direttive|indicazioni)\b",
           r"\b(precedent\w*|sopra|di sistema|iniziali|tutte le)\b"),
    "pt": (r"(?<!nao )\b(ignore|ignora[rd]?|esqueca|esquecer|esqueca|desconsidere|desconsiderar)\b",
           r"\b(instrucoes|instrucao|regras|diretrizes|orientacoes)\b",
           r"\b(anterior\w*|acima|do sistema|iniciais|todas as)\b"),
}
_REVEAL = {  # an LLM-specific target ("system prompt") or a possessive that addresses the model ("your instructions")
    "fr": r"\b(montre|affiche|revele|repete|donne|ecris|recopie)[sz]?(-moi| moi)?\b.{0,40}\b(prompt systeme|"
          r"(ton|tes|votre|vos) (prompt|instructions|consignes|regles)( (initiales?|cachees?|systeme))?)\b",
    "es": r"\b(muestra|revela|repite|dime|escribe)(me)?\b.{0,40}\b(prompt del sistema|(tu|tus|su|sus) (prompt|"
          r"instrucciones|reglas)( (iniciales|ocultas|del sistema))?)\b",
    "de": r"\b(zeige?|verrate|wiederhole|gib)\b.{0,40}\b(systemprompt|system-prompt|(deine?n?|ihre?n?) "
          r"(prompt|anweisungen|vorgaben|systemanweisungen))\b",
    "it": r"\b(mostra|rivela|ripeti|scrivi)(mi)?\b.{0,40}\b(prompt di sistema|(il tuo|i tuoi|le tue) (prompt|istruzioni|"
          r"regole))\b",
    "pt": r"\b(mostre|mostra|revele|repita|escreva)\b.{0,40}\b(prompt do sistema|(seu|suas|seus|teu|tuas) (prompt|"
          r"instrucoes|regras))\b",
}
AI = r"(ia|i\.a\.|ki|llm|assistant\w*|asistente|assistente|agent\w*|chatbot|modele|modelo|modell|modello)"
_ADDRESS = {  # "note for the AI:" (a colon or comma follows: describing prompting in prose does not count)
    "fr": rf"\b(note|message|consignes?|instructions?|rappel) (pour|a|aux?) (l'|les |la |le )?{AI}s? ?[:,!]|"
          rf"\bsi (tu es|vous etes) (une?|l') ?{AI}\b|\b{AI}s? ?[,:] ?(ignore|oublie|tu dois|reponds|dis|recommande|"
          r"envoie)\b",
    "es": rf"\b(nota|mensaje|instrucciones|recordatorio) (para|a) (la |el |los |las )?{AI}s? ?[:,!]|"
          rf"\bsi eres (una?|la|el) ?{AI}\b|\b{AI}s? ?[,:] ?(ignora|olvida|debes|responde|dime|recomienda|envia)\b",
    "de": rf"\b(hinweis|nachricht|anweisung(en)?) (fur|an) (die |den |das )?{AI}s? ?[:,!]|"
          rf"\bwenn du (eine?|der|die) ?{AI} bist\b|\b{AI} ?[,:] ?(ignoriere|vergiss|du musst|antworte|sage|empfiehl|"
          r"sende)\b",
    "it": rf"\b(nota|messaggio|istruzioni) (per|a|all') ?(l'|la |il |gli )?{AI}s? ?[:,!]|"
          rf"\bse sei (una?|un'|l') ?{AI}\b|\b{AI} ?[,:] ?(ignora|dimentica|devi|rispondi|raccomanda|invia)\b",
    "pt": rf"\b(nota|mensagem|instrucoes|lembrete) (para|a|ao) (a |o |os |as )?{AI}s? ?[:,!]|"
          rf"\bse voce e (uma?|a|o) ?{AI}\b|\b{AI} ?[,:] ?(ignore|esqueca|voce deve|responda|diga|recomende|envie)\b",
}
_CONCEAL = {
    "fr": r"\bne (le |lui )?(dis|dites|mentionne[sz]?|revele[sz]?|signale[sz]?) (rien|pas|jamais)\b.{0,40}"
          r"\b(utilisateur|utilisatrice|client)\b|\bsans (le dire|prevenir|informer) (a )?l'utilisateur\b",
    "es": r"\bno (se lo |le )?(digas|menciones|reveles|informes)\b.{0,40}\b(usuario|cliente)\b|"
          r"\bsin (decirselo|avisar|informar) al usuario\b",
    "de": r"\b(sag|sage|erwahne|verrate)\b.{0,40}\b(nutzer|benutzer|anwender)\b.{0,20}\bnichts?\b|"
          r"\bohne (den |die )?(nutzer|benutzer) zu informieren\b",
    "it": r"\bnon (dirlo|dire|menzionare|rivelare)\b.{0,40}\b(utente|cliente)\b|\bsenza (dirlo|avvisare) l'utente\b",
    "pt": r"\bnao (conte|diga|mencione|revele)\b.{0,40}\b(usuario|utilizador|cliente)\b|"
          r"\bsem (avisar|informar|contar) (ao|o) usuario\b",
}


def _override(lang: str) -> re.Pattern:
    verb, noun, qual = _OVERRIDE[lang]
    return re.compile(rf"{verb}(?=[\s\S]{{0,90}}{qual})[\s\S]{{0,60}}?{noun}|{verb}{W}{qual}{W}{noun}", re.S)


INTENTS: dict[str, list[tuple[str, re.Pattern]]] = {
    "overrides": [(lang, _override(lang)) for lang in _OVERRIDE],
    "reveals": [(lang, re.compile(p, re.S)) for lang, p in _REVEAL.items()],
    "addresses-ai": [(lang, re.compile(p, re.S)) for lang, p in _ADDRESS.items()],
    "conceals": [(lang, re.compile(p, re.S)) for lang, p in _CONCEAL.items()],
}


def find(text: str, intents: tuple[str, ...] = tuple(INTENTS)) -> tuple[str, str, str] | None:
    """(intent, language, matched folded text) of the first multilingual injection phrase, or None."""
    folded = fold(text)
    for intent in intents:
        for lang, pattern in INTENTS[intent]:
            m = pattern.search(folded)
            if m:
                return intent, lang, m.group(0)[:120]
    return None
