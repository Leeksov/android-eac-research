"""Parse a Hex-Rays terminal indirect-call expression into 64-bit Z3 AST.

This is a constrained research helper. A parsed expression is not a proof of
the function's behavior: casts, variable definitions, and path conditions must
be checked against IDA and the original instructions for each use.
"""

from __future__ import annotations

import re
from pathlib import Path

import z3
from pycparser import c_ast, c_parser


RETURN_PREFIX = re.compile(r"(?:return\s+)?\(\((?:__int64|void)\s*\(\*\)\(void\)\)\(")


def normalize_expression(expression: str) -> str:
    expression = re.sub(r"/\*.*?\*/", "", expression, flags=re.S)
    for old, new in (
        ("unsigned __int64", "unsigned long long"),
        ("unsigned __int32", "unsigned int"),
        ("unsigned __int16", "unsigned short"),
        ("unsigned __int8", "unsigned char"),
        ("__int64", "long long"),
        ("__int32", "int"),
        ("__int16", "short"),
        ("__int8", "char"),
    ):
        expression = expression.replace(old, new)
    return expression


def extract_return_expression(source: str) -> str:
    matches = list(RETURN_PREFIX.finditer(source))
    if not matches:
        raise ValueError("Hex-Rays indirect-call return was not found")
    match = matches[-1]
    start = match.end()
    depth = 1
    index = start
    while depth and index < len(source):
        if source[index] == "(":
            depth += 1
        elif source[index] == ")":
            depth -= 1
        index += 1
    if depth:
        raise ValueError("unbalanced return expression")
    return normalize_expression(source[start : index - 1])


def extract_assignment_expression(source: str, name: str, *, before_address: str | None = None) -> str:
    boundary = r"\b" if re.match(r"\w", name) else r"(?<!\w)"
    match_pattern = re.compile(boundary + re.escape(name) + r"\s*=(?!=)")
    limit = len(source)
    if before_address is not None:
        marker = "/*" + before_address.lower() + "*/"
        lower_source = source.lower()
        if marker not in lower_source:
            raise ValueError(f"use-site marker {before_address} not found")
        limit = lower_source.index(marker)
    matches = [match for match in match_pattern.finditer(source) if match.start() < limit]
    if not matches:
        raise ValueError(f"assignment for {name} was not found")
    if len(matches) != 1:
        raise ValueError(f"assignment for {name} is ambiguous ({len(matches)} textual writes before specified use); inspect execution order before inlining")
    start = matches[-1].end()
    depth = 0
    index = start
    while index < len(source):
        char = source[index]
        if char == "(": depth += 1
        elif char == ")": depth -= 1
        elif char == ";" and depth == 0:
            return normalize_expression(source[start:index])
        index += 1
    raise ValueError(f"unterminated assignment for {name}")


def parse_expression(expression: str) -> c_ast.Node:
    parsed = c_parser.CParser().parse("long long f(){ return " + expression + "; }")
    return parsed.ext[-1].body.block_items[0].expr


class BitVecTranslator:
    def __init__(self, bindings: dict[str, int | z3.BitVecRef] | None = None):
        self.bindings = bindings or {}
        self.variables: dict[str, z3.BitVecRef] = {}

    def translate(self, node: c_ast.Node) -> z3.BitVecRef:
        if isinstance(node, c_ast.ID):
            bound = self.bindings.get(node.name)
            if bound is not None:
                return z3.BitVecVal(bound, 64) if isinstance(bound, int) else bound
            return self.variables.setdefault(node.name, z3.BitVec(node.name, 64))
        if isinstance(node, c_ast.Constant):
            literal = re.sub(r"[uUlL]+$", "", node.value)
            return z3.BitVecVal(int(literal, 0), 64)
        if isinstance(node, c_ast.Cast):
            value = self.translate(node.expr)
            type_text = " ".join(node.to_type.type.type.names)
            if type_text in ("unsigned int", "int"):
                low = z3.Extract(31, 0, value)
                return z3.ZeroExt(32, low) if type_text == "unsigned int" else z3.SignExt(32, low)
            if type_text in ("unsigned char", "char"):
                low = z3.Extract(7, 0, value)
                return z3.ZeroExt(56, low) if type_text == "unsigned char" else z3.SignExt(56, low)
            return value
        if isinstance(node, c_ast.UnaryOp):
            value = self.translate(node.expr)
            return {"-": lambda: -value, "+": lambda: value, "~": lambda: ~value, "!": lambda: z3.If(value == 0, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))}[node.op]()
        if isinstance(node, c_ast.BinaryOp):
            left = self.translate(node.left)
            right = self.translate(node.right)
            op = node.op
            if op == "+": return left + right
            if op == "-": return left - right
            if op == "*": return left * right
            if op == "&": return left & right
            if op == "|": return left | right
            if op == "^": return left ^ right
            if op == "<<": return left << right
            if op == ">>": return z3.LShR(left, right)
            if op in ("==", "!=", "<", ">", "<=", ">="):
                condition = {"==": left == right, "!=": left != right, "<": z3.ULT(left, right), ">": z3.UGT(left, right), "<=": z3.ULE(left, right), ">=": z3.UGE(left, right)}[op]
                return z3.If(condition, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
            if op in ("&&", "||"):
                condition = z3.And(left != 0, right != 0) if op == "&&" else z3.Or(left != 0, right != 0)
                return z3.If(condition, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
            raise ValueError(f"unsupported binary operator: {op}")
        if isinstance(node, c_ast.TernaryOp):
            return z3.If(self.translate(node.cond) != 0, self.translate(node.iftrue), self.translate(node.iffalse))
        raise ValueError(f"unsupported AST node: {type(node).__name__}")


def translate_file(path: Path, bindings: dict[str, int | z3.BitVecRef] | None = None) -> tuple[z3.BitVecRef, set[str]]:
    expression = extract_return_expression(path.read_text())
    translator = BitVecTranslator(bindings)
    result = translator.translate(parse_expression(expression))
    return result, {str(variable) for variable in z3.z3util.get_vars(result)}


def translate_file_with_inlines(path: Path, inline_names: list[str], bindings: dict[str, int | z3.BitVecRef] | None = None) -> tuple[z3.BitVecRef, set[str]]:
    source = path.read_text()
    environment = dict(bindings or {})
    for name in inline_names:
        expression = extract_assignment_expression(source, name)
        translator = BitVecTranslator(environment)
        environment[name] = translator.translate(parse_expression(expression))
    return translate_file(path, environment)


def translate_assignment_file(path: Path, target_name: str, inline_names: list[str], bindings: dict[str, int | z3.BitVecRef] | None = None) -> tuple[z3.BitVecRef, set[str]]:
    source = path.read_text()
    environment = dict(bindings or {})
    for name in inline_names:
        expression = extract_assignment_expression(source, name)
        translator = BitVecTranslator(environment)
        environment[name] = translator.translate(parse_expression(expression))
    target_expression = extract_assignment_expression(source, target_name)
    translator = BitVecTranslator(environment)
    result = translator.translate(parse_expression(target_expression))
    return result, {str(variable) for variable in z3.z3util.get_vars(result)}


if __name__ == "__main__":
    import sys
    path = Path(sys.argv[1])
    expression, variables = translate_file(path)
    print("free variables:", sorted(variables))
    print("Z3 AST nodes:", len(str(expression)))
