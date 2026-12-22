"""IAM conditions on a resource's name, type or service, decided for the buckets and the secrets of an inventory.

A role binding on a project (or a folder, an organization) may carry a condition such as Google's own example::

    resource.type == 'storage.googleapis.com/Object' && resource.name.startsWith('projects/_/buckets/site-assets/')

The graph asks one question of such a binding: does it let its member read objects of THIS bucket, or versions of
THIS secret? The objects of a bucket are not listed, so the question is asked of a family of resources that share
a type, a service and the beginning of their name (``projects/_/buckets/BUCKET/objects/`` followed by anything):

- ``ALL``: the condition holds for every object of the bucket (or version of the secret): the binding counts;
- ``SOME``: it holds for a part of them (a longer prefix, one exact name): the move exists and says so;
- ``NONE``: it holds for none: the binding gives nothing on this resource;
- ``UNDECIDED``: it uses something that is not read here (the time of day, a tag, ``extract``), or combines two
  partial conditions that may not hold together: the binding is left out and listed, as before.

From Google's documentation: the expression language is a subset of CEL with ``&&``, ``||`` and ``!``; a bucket is
``projects/_/buckets/NAME`` and an object ``projects/_/buckets/NAME/objects/OBJECT``; a secret is
``projects/PROJECT_NUMBER/secrets/ID`` (the number, not the project id) and a version
``.../versions/VERSION``; ``resource.type`` is compared for exact equality or inequality; a prefix without its
final slash "matches a bucket as well as the objects in that bucket", and so every bucket whose name starts the
same way. That last case is decided as written: it is how such a condition lets in more than its author meant.
"""
from __future__ import annotations

import re

ALL, SOME, NONE, UNDECIDED = "all", "some", "none", "undecided"
OBJECT, VERSION = "storage.googleapis.com/Object", "secretmanager.googleapis.com/SecretVersion"

_TOKEN = re.compile(r"""\s*(?:("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(&&)|(\|\|)|(!(?!=))|(\()|(\))|([^\s"'&|!()]+|!=|&|\|))""")
_STRING = r'"((?:[^"\\]|\\.)*)"'
# resource.name.startsWith("x") / .endsWith("x"), or resource.name|type|service == / != "x" (spaces already removed)
_ATOM = re.compile(r"^resource\.(?:(name)\.(startsWith|endsWith)\(" + _STRING + r"\)|(name|type|service)(==|!=)"
                   + _STRING + r")$")


class Family:
    """The resources one question is about: a type, a service, and names that begin with ``prefix``."""

    def __init__(self, kind: str, name: str, project_number: str = ""):
        if kind == "bucket":
            self.type, self.service, self.prefix = OBJECT, "storage.googleapis.com", f"projects/_/buckets/{name}/objects/"
            self.free_suffix = True       # an object name may end with anything
        else:   # a secret: its inventory name is already projects/NUMBER/secrets/ID
            self.type, self.service = VERSION, "secretmanager.googleapis.com"
            known = name if name.startswith("projects/") else (f"projects/{project_number}/secrets/{name}" if project_number else "")
            self.prefix = f"{known}/versions/" if known else ""
            self.free_suffix = False


def _tokens(expression: str) -> list[tuple[str, str]] | None:
    out, pos = [], 0
    while pos < len(expression):
        if expression[pos:].strip() == "":
            break
        m = _TOKEN.match(expression, pos)
        if not m or m.end() == pos:
            return None
        string, and_, or_, not_, lp, rp, text = m.groups()
        if string is not None:   # one spelling for a string: double quotes
            out.append(("text", '"' + string[1:-1].replace('"', '\\"') + '"'))
        else:
            out.append(("and", "&&") if and_ else ("or", "||") if or_ else ("not", "!") if not_ else
                       ("(", "(") if lp else (")", ")") if rp else ("text", text))
        pos = m.end()
    return out


def parse(expression: str):
    """The expression as a tree of ("and" | "or", left, right), ("not", x), ("atom", text); None when it is not
    even balanced. An atom that is not one of the comparisons read here stays in the tree and is never decided."""
    tokens = _tokens(expression or "")
    if not tokens:
        return None
    pos = 0

    def peek() -> str:
        return tokens[pos][0] if pos < len(tokens) else ""

    def either():
        nonlocal pos
        left = both()
        while left is not None and peek() == "or":
            pos += 1
            right = both()
            left = ("or", left, right) if right is not None else None
        return left

    def both():
        nonlocal pos
        left = unary()
        while left is not None and peek() == "and":
            pos += 1
            right = unary()
            left = ("and", left, right) if right is not None else None
        return left

    def unary():
        nonlocal pos
        if peek() == "not":
            pos += 1
            inner = unary()
            return ("not", inner) if inner is not None else None
        if peek() == "(":
            pos += 1
            inner = either()
            if inner is None or peek() != ")":
                return None
            pos += 1
            return inner
        text, depth = "", 0      # an atom: up to the next && or || outside the parentheses of a call
        while pos < len(tokens):
            kind, value = tokens[pos]
            if depth == 0 and kind in ("and", "or", ")"):
                break
            depth += (kind == "(") - (kind == ")")
            text += value
            pos += 1
        return ("atom", text) if text and depth == 0 else None

    tree = either()
    return tree if tree is not None and pos == len(tokens) else None


def _atom(text: str, family: Family) -> str:
    m = _ATOM.match(text)
    if not m or not family.prefix:
        return UNDECIDED
    _, function, argument, attribute, operator, value = m.groups()
    if function == "startsWith":
        return ALL if family.prefix.startswith(argument) else SOME if argument.startswith(family.prefix) else NONE
    if function == "endsWith":      # any object name can end this way; a secret version is a number or an alias
        return SOME if family.free_suffix else UNDECIDED
    if attribute == "name":         # one exact name: a member of the family, or not one of its names at all
        one = value.startswith(family.prefix) and len(value) > len(family.prefix)
        return (SOME if one else NONE) if operator == "==" else (SOME if one else ALL)
    same = value == (family.type if attribute == "type" else family.service)
    return ALL if same == (operator == "==") else NONE


def evaluate(tree, family: Family) -> str:
    """ALL, SOME, NONE or UNDECIDED for the resources of ``family``."""
    kind = tree[0]
    if kind == "atom":
        return _atom(tree[1], family)
    if kind == "not":
        inner = evaluate(tree[1], family)
        if inner in (ALL, NONE):
            return NONE if inner == ALL else ALL
        # the rest of a part is a part when that part is one comparison; of a combination it is not known
        return SOME if inner == SOME and tree[1][0] == "atom" else UNDECIDED
    left, right = evaluate(tree[1], family), evaluate(tree[2], family)
    if kind == "and":
        if NONE in (left, right):
            return NONE
        if UNDECIDED in (left, right) or (left, right) == (SOME, SOME):   # two parts that may not overlap
            return UNDECIDED
        return ALL if (left, right) == (ALL, ALL) else SOME
    if ALL in (left, right):
        return ALL
    if SOME in (left, right):
        return SOME
    return NONE if (left, right) == (NONE, NONE) else UNDECIDED
