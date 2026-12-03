"""proofs-A: config-free symbolic execution of a whole Hex-Rays handler body.

Instead of per-handler manual bindings (prove_parsed_handler.py), this module
executes the complete straight-line/if-else Hex-Rays pseudocode of a handler
with typed 64-bit Z3 bit-vectors:

* the context pointer (the never-assigned pointer declared ``// x20``) is the
  symbol CTX; context slot k (byte offset 8k) starts as an opaque symbol,
  except slot 98 (ctx+0x310) = literal input state and slot 1 (ctx+0x8) =
  image delta -0xB62 (same convention as all existing proofs);
* every comparison / truth test whose value is not a constant after
  substituting the literal state becomes a free Boolean *atom* (identical
  comparisons share one atom).  This is a sound over-approximation: atoms that
  are correlated in reality are treated as independent;
* other memory, registers and call results are opaque symbols;
* the result is the exact set of (ctx slot 98 at return, call target) values
  over all atom assignments (AllSAT with blocking clauses), i.e. a
  conservative exit set for the given literal input only.

Trust base / caveats (recorded per handler): Hex-Rays output correctness, C
integer semantics as printed by Hex-Rays, stores through non-context pointers
assumed not to alias context slots read later, body calls assumed not to
modify context slots.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import z3
from pycparser import c_ast, c_parser

DELTA = (1 << 64) - 0xB62
STATE_SLOT = 98

PRELUDE = """
typedef long long i64_t; typedef unsigned long long u64_t;
typedef long long i128_t; typedef unsigned long long u128_t;
typedef int i32_t; typedef unsigned int u32_t;
typedef short i16_t; typedef unsigned short u16_t;
typedef char i8_t; typedef unsigned char u8_t;
typedef unsigned long long _QWORD; typedef unsigned int _DWORD;
typedef unsigned short _WORD; typedef unsigned char _BYTE;
typedef unsigned long long _OWORD;
typedef unsigned char _BOOL1; typedef int _BOOL4; typedef long long _BOOL8;
typedef unsigned char bool;
"""

TYPE_REPL = [
    ("unsigned __int128", "u128_t"), ("signed __int128", "i128_t"), ("__int128", "i128_t"),
    ("unsigned __int64", "u64_t"), ("signed __int64", "i64_t"), ("__int64", "i64_t"),
    ("unsigned __int32", "u32_t"), ("signed __int32", "i32_t"), ("__int32", "i32_t"),
    ("unsigned __int16", "u16_t"), ("signed __int16", "i16_t"), ("__int16", "i16_t"),
    ("unsigned __int8", "u8_t"), ("signed __int8", "i8_t"), ("__int8", "i8_t"),
    ("__fastcall", ""), ("__cdecl", ""), ("__noreturn", ""), ("__usercall", ""),
]


def free_vars(expr) -> set[str]:
    """DAG-aware set of uninterpreted constant names (z3util.get_vars is tree-exponential)."""
    out: set[str] = set()
    seen: set[int] = set()
    stack = [expr]
    while stack:
        e = stack.pop()
        key = e.get_id()
        if key in seen:
            continue
        seen.add(key)
        if z3.is_const(e):
            if e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                out.add(str(e))
            continue
        stack.extend(e.children())
    return out


def find_const(expr, names: dict):
    """Return the z3 constants in expr whose names are in `names` (DAG-aware)."""
    return [names[n] for n in free_vars(expr) if n in names]


class Unsupported(Exception):
    """Pseudocode construct outside the modelled subset."""


def preprocess(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    source = re.sub(r"//[^\n]*", "", source)
    for old, new in TYPE_REPL:
        source = source.replace(old, new)
    # Hex-Rays numeric suffixes (i64, ui64) and pycparser-unfriendly 'uLL'.
    source = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)(?:ui64|i64)\b", r"\1LL", source)
    # Hex-Rays named register arguments '(a1: v97)'
    source = re.sub(r"([(,]\s*)(?:a\d+|[xw]\d+)\s*:\s", r"\1", source)
    return source


# ----------------------------------------------------------------- types
@dataclass(frozen=True)
class IntT:
    width: int
    signed: bool


@dataclass(frozen=True)
class PtrT:
    elem: int  # element size in bytes (1 for void/char/function)


I32 = IntT(32, True)
U64 = IntT(64, False)
I64 = IntT(64, True)

NAME_TYPES = {
    "i128_t": IntT(128, True), "u128_t": IntT(128, False), "_OWORD": IntT(128, False),
    "i64_t": I64, "u64_t": U64, "_QWORD": U64, "_BOOL8": I64,
    "i32_t": I32, "u32_t": IntT(32, False), "_DWORD": IntT(32, False), "_BOOL4": I32,
    "i16_t": IntT(16, True), "u16_t": IntT(16, False), "_WORD": IntT(16, False),
    "i8_t": IntT(8, True), "u8_t": IntT(8, False), "_BYTE": IntT(8, False),
    "bool": IntT(8, False), "_BOOL1": IntT(8, False),
}


def type_from_names(names: list[str]) -> IntT:
    for name in names:
        if name in NAME_TYPES:
            return NAME_TYPES[name]
    unsigned = "unsigned" in names
    core = [n for n in names if n not in ("unsigned", "signed", "const", "volatile")]
    if core.count("long") >= 1:
        return IntT(64, not unsigned)
    if "short" in core:
        return IntT(16, not unsigned)
    if "char" in core:
        return IntT(8, not unsigned)  # IDA default: char is signed
    if "int" in core or not core:
        return IntT(32, not unsigned)
    if "void" in core:
        return IntT(64, False)
    if "double" in core or "float" in core:
        raise Unsupported("floating point type")
    raise Unsupported(f"type {names}")


def sizeof_type(node) -> int:
    if isinstance(node, c_ast.Typename):
        node = node.type
    if isinstance(node, c_ast.PtrDecl):
        return 8
    if isinstance(node, c_ast.TypeDecl):
        inner = node.type
        if isinstance(inner, c_ast.IdentifierType):
            if inner.names == ["void"]:
                return 1
            return type_from_names(inner.names).width // 8
    if isinstance(node, c_ast.FuncDecl):
        return 1
    raise Unsupported(f"sizeof {type(node).__name__}")


def ctype(node):
    """Map a pycparser type node to IntT/PtrT (arrays decay to pointers)."""
    if isinstance(node, (c_ast.Typename, c_ast.Decl)):
        node = node.type
    if isinstance(node, c_ast.PtrDecl):
        return PtrT(sizeof_type(node.type))
    if isinstance(node, c_ast.ArrayDecl):
        return PtrT(sizeof_type(node.type))
    if isinstance(node, c_ast.TypeDecl):
        if isinstance(node.type, c_ast.IdentifierType):
            return type_from_names(node.type.names)
    raise Unsupported(f"type node {type(node).__name__}")


# ----------------------------------------------------------------- values
@dataclass
class Val:
    bv: z3.BitVecRef
    t: object  # IntT | PtrT

    @property
    def width(self) -> int:
        return 64 if isinstance(self.t, PtrT) else self.t.width


def resize(bv: z3.BitVecRef, width: int, signed: bool) -> z3.BitVecRef:
    cur = bv.size()
    if cur == width:
        return bv
    if cur > width:
        return z3.Extract(width - 1, 0, bv)
    return z3.SignExt(width - cur, bv) if signed else z3.ZeroExt(width - cur, bv)


def convert(v: Val, t) -> Val:
    src_signed = isinstance(v.t, IntT) and v.t.signed
    width = 64 if isinstance(t, PtrT) else t.width
    return Val(resize(v.bv, width, src_signed), t)


def promote(t) -> IntT:
    if isinstance(t, PtrT):
        return U64
    if t.width < 32:
        return I32
    return t


def common(a, b) -> IntT:
    a, b = promote(a), promote(b)
    if a == b:
        return a
    if a.signed == b.signed:
        return a if a.width >= b.width else b
    u, s = (a, b) if not a.signed else (b, a)
    if u.width >= s.width:
        return u
    return s  # signed type strictly wider


def cbool(cond: z3.BoolRef) -> Val:
    return Val(z3.If(cond, z3.BitVecVal(1, 32), z3.BitVecVal(0, 32)), I32)


# ----------------------------------------------------------------- engine
@dataclass
class Path_:
    cond: z3.BoolRef
    next_state: z3.BitVecRef | None
    target: z3.BitVecRef
    next_state_issue: str | None = None


@dataclass
class Env:
    vars: dict = field(default_factory=dict)       # name -> Val
    ctx: dict = field(default_factory=dict)        # byte offset -> 64-bit BV (8-aligned slots)
    stack: dict = field(default_factory=dict)      # (base, off, width) -> BV
    ctx_slot98_unresolved: bool = False
    slot98_written: bool = False

    def copy(self) -> "Env":
        return Env(dict(self.vars), dict(self.ctx), dict(self.stack), self.ctx_slot98_unresolved, self.slot98_written)


class Engine:
    def __init__(self, source: str, state: int, *, max_paths: int = 64):
        self.raw = source
        self.state = state
        self.max_paths = max_paths
        self.atoms: list[tuple[z3.BoolRef, z3.BoolRef]] = []  # (comparison expr, atom var)
        self.atom_names: dict[str, str] = {}
        self.counter = 0
        self.caveats: set[str] = set()
        self.ctx_sym = z3.BitVec("CTX", 64)
        self.decl_types: dict[str, object] = {}
        self.arrays: set[str] = set()
        self.ctx_var: str | None = None
        self.unknown_stores = 0
        self.current_site = "?"
        self.prelude_lines = PRELUDE.count("\n")
        self.orig_lines = source.split("\n")
        self.body_calls = 0
        text = preprocess(source)
        try:
            self.ast = c_parser.CParser().parse(PRELUDE + text)
        except Exception as exc:  # pycparser ParseError
            raise Unsupported(f"pycparser: {str(exc)[:120]}")
        funcs = [e for e in self.ast.ext if isinstance(e, c_ast.FuncDef)]
        if len(funcs) != 1:
            raise Unsupported("expected exactly one function")
        self.func = funcs[0]
        # context pointer = pointer declared with '// x20' in the original
        for match in re.finditer(r"^\s*[^;\n]*?[\s*](v\d+|a\d+); // x20\s*$", source, flags=re.M):
            self.ctx_var = match.group(1)
            break
        if self.ctx_var is None:
            if "JUMPOUT(" in source:
                raise Unsupported("JUMPOUT (Hex-Rays could not follow control flow)")
            raise Unsupported("context pointer (x20) declaration not found")

    # -- symbols
    def fresh(self, prefix: str, width: int = 64) -> z3.BitVecRef:
        self.counter += 1
        return z3.BitVec(f"{prefix}_{self.counter}", width)

    def is_atom_only(self, expr) -> bool:
        atom_vars = {str(a) for _, a in self.atoms}
        return free_vars(expr) <= atom_vars

    def atomize(self, cond: z3.BoolRef, label: str) -> z3.BoolRef:
        cond = z3.simplify(cond)
        if z3.is_true(cond) or z3.is_false(cond):
            return cond
        if self.is_atom_only(cond):
            return cond
        negate = False
        core = cond
        while z3.is_not(core):
            core = core.arg(0)
            negate = not negate
        for expr, var in self.atoms:
            if expr.eq(core):
                return z3.Not(var) if negate else var
        var = z3.Bool(f"atom{len(self.atoms)}")
        self.atoms.append((core, var))
        self.atom_names[str(var)] = f"{label} @ {self.current_site}"
        return z3.Not(var) if negate else var

    def truth(self, v: Val, label: str) -> z3.BoolRef:
        return self.atomize(v.bv != 0, label)

    # -- memory
    def split_address(self, addr: z3.BitVecRef):
        """Yield (guard, base_symbol_or_None, offset_or_None, simplified_addr)."""
        addr = z3.simplify(addr)
        atom_vars = {str(a): a for _, a in self.atoms}
        present = find_const(addr, atom_vars)
        if present and len(present) <= 4:
            import itertools
            out = []
            for values in itertools.product((False, True), repeat=len(present)):
                guard = z3.And(*[a if val else z3.Not(a) for a, val in zip(present, values)])
                sub = z3.simplify(z3.substitute(addr, *[(a, z3.BoolVal(val)) for a, val in zip(present, values)]))
                out.append((guard, *self.base_offset(sub), sub))
            return out
        return [(z3.BoolVal(True), *self.base_offset(addr), addr)]

    def base_offset(self, addr: z3.BitVecRef):
        terms = list(addr.children()) if z3.is_app_of(addr, z3.Z3_OP_BADD) else [addr]
        bases, const, other = [], 0, False
        for term in terms:
            if z3.is_bv_value(term):
                const += term.as_long()
            elif z3.is_const(term) and (str(term) == "CTX" or str(term).startswith(("ADDR_", "STACK_"))):
                bases.append(str(term))
            else:
                other = True
        const &= (1 << 64) - 1
        if len(bases) == 1 and not other:
            off = const - (1 << 64) if const >= 1 << 63 else const
            return bases[0], off
        names = free_vars(addr)
        if "CTX" in names:
            return "UNRESOLVED_CTX", None
        if bases or any(n.startswith(("ADDR_", "STACK_")) for n in names):
            return "UNRESOLVED_LOCAL", None
        return None, None

    def ctx_slot(self, env: Env, slot: int) -> z3.BitVecRef:
        off = slot * 8
        if off not in env.ctx:
            if slot == STATE_SLOT:
                env.ctx[off] = z3.BitVecVal(self.state, 64)
            elif slot == 1:
                env.ctx[off] = z3.BitVecVal(DELTA, 64)
            else:
                env.ctx[off] = z3.BitVec(f"ctx_{off:x}", 64)
        return env.ctx[off]

    def load(self, env: Env, addr: z3.BitVecRef, t) -> Val:
        width = 64 if isinstance(t, PtrT) else t.width
        result = None
        for guard, base, off, sub in reversed(self.split_address(addr)):
            value = self.load_one(env, base, off, width)
            result = value if result is None else z3.If(guard, value, result)
        return Val(result, t)

    def load_one(self, env: Env, base, off, width) -> z3.BitVecRef:
        if base == "CTX":
            slot, inner = divmod(off, 8)
            if inner * 8 + width > 64:
                if width == 128 and inner == 0:
                    return z3.Concat(self.ctx_slot(env, slot + 1), self.ctx_slot(env, slot))
                raise Unsupported("cross-slot context load")
            word = self.ctx_slot(env, slot)
            return z3.Extract(inner * 8 + width - 1, inner * 8, word)
        if base is not None and base.startswith("ADDR_"):
            name = base[5:]
            var = env.vars.get(name)
            if var is None:
                var = self.read_var(env, name)
            if off < 0 or off * 8 + width > var.width:
                self.caveats.add("stack access outside the addressed local treated as opaque scratch memory")
                return self.fresh("stk", width)
            return z3.Extract(off * 8 + width - 1, off * 8, var.bv)
        if base is not None and base.startswith("STACK_"):
            key = (base, off, width)
            if key not in env.stack:
                env.stack[key] = self.fresh("stk", width)
            return env.stack[key]
        if base == "UNRESOLVED_CTX":
            self.caveats.add("context load with unresolved offset treated as opaque")
        return self.fresh("mem", width)

    def store(self, env: Env, addr: z3.BitVecRef, value: Val):
        width = value.width
        for guard, base, off, sub in self.split_address(addr):
            old = None
            if base == "CTX":
                slot, inner = divmod(off, 8)
                if slot == STATE_SLOT or (width == 128 and slot + 1 == STATE_SLOT):
                    env.slot98_written = True
                if inner * 8 + width > 64:
                    if width == 128 and inner == 0:
                        lo = z3.Extract(63, 0, value.bv)
                        hi = z3.Extract(127, 64, value.bv)
                        for s, part in ((slot, lo), (slot + 1, hi)):
                            cur = self.ctx_slot(env, s)
                            env.ctx[s * 8] = z3.If(guard, part, cur)
                        continue
                    raise Unsupported("cross-slot context store")
                word = self.ctx_slot(env, slot)
                parts = []
                if inner * 8 + width < 64:
                    parts.append(z3.Extract(63, inner * 8 + width, word))
                parts.append(value.bv)
                if inner:
                    parts.append(z3.Extract(inner * 8 - 1, 0, word))
                new = z3.Concat(*parts) if len(parts) > 1 else parts[0]
                env.ctx[slot * 8] = z3.If(guard, new, word)
            elif base is not None and base.startswith("ADDR_"):
                name = base[5:]
                var = env.vars.get(name) or self.read_var(env, name)
                if off < 0 or off * 8 + width > var.width:
                    self.caveats.add("stack access outside the addressed local treated as opaque scratch memory")
                    self.unknown_stores += 1
                    continue
                parts = []
                if off * 8 + width < var.width:
                    parts.append(z3.Extract(var.width - 1, off * 8 + width, var.bv))
                parts.append(value.bv)
                if off:
                    parts.append(z3.Extract(off * 8 - 1, 0, var.bv))
                new = z3.Concat(*parts) if len(parts) > 1 else parts[0]
                env.vars[name] = Val(z3.If(guard, new, var.bv), var.t)
            elif base is not None and base.startswith("STACK_"):
                key = (base, off, width)
                # drop overlapping entries of other widths (conservative)
                for k in [k for k in env.stack if k[0] == base and k != key and not (k[1] + k[2] // 8 <= off or off + width // 8 <= k[1])]:
                    del env.stack[k]
                cur = env.stack.get(key)
                env.stack[key] = value.bv if cur is None else z3.If(guard, value.bv, cur)
            elif base == "UNRESOLVED_CTX":
                env.ctx_slot98_unresolved = True
                self.caveats.add("context store with unresolved offset (may hit ctx+0x310)")
            else:
                self.unknown_stores += 1

    # -- variables
    def read_var(self, env: Env, name: str) -> Val:
        if name in env.vars:
            return env.vars[name]
        if name in self.arrays:
            return Val(z3.BitVec(f"STACK_{name}", 64), self.decl_types[name])
        if name == "STACK" and name not in self.decl_types:
            return Val(z3.BitVec("STACK_STACK", 64), PtrT(1))
        if self.global_base(name) is not None:
            self.caveats.add("global data read treated as opaque")
            g = self.global_base(name)
            return Val(self.fresh("glob", g.t.elem * 8 if g.t.elem <= 8 else 64), IntT(min(g.t.elem * 8, 64), False))
        if name in ("true", "false") and name not in self.decl_types:
            return Val(z3.BitVecVal(int(name == "true"), 8), IntT(8, False))
        t = self.decl_types.get(name)
        if t is None:
            m = re.fullmatch(r"sub_([0-9A-Fa-f]+)", name)
            if m:
                return Val(z3.BitVecVal(int(m.group(1), 16), 64), PtrT(1))
            raise Unsupported(f"undeclared identifier {name}")
        if name == self.ctx_var:
            val = Val(self.ctx_sym, t)
        else:
            width = 64 if isinstance(t, PtrT) else t.width
            val = Val(z3.BitVec(f"in_{name}", width), t)
        env.vars[name] = val
        return val

    # -- expressions
    def literal(self, node: c_ast.Constant) -> Val:
        text = node.value
        if node.type == "char":
            body = text[1:-1]
            value = ord(body) if len(body) == 1 else int(body[2:], 16) if body.startswith("\\x") else {"\\0": 0, "\\n": 10, "\\t": 9, "\\r": 13, "\\\\": 92, "\\'": 39}.get(body)
            if value is None:
                raise Unsupported(f"char literal {text}")
            return Val(z3.BitVecVal(value, 32), I32)
        if node.type not in ("int", "unsigned int", "long int", "unsigned long int", "long long int", "unsigned long long int"):
            raise Unsupported(f"literal {text}")
        m = re.fullmatch(r"(0[xX][0-9A-Fa-f]+|0[0-7]*|[1-9]\d*)([uUlL]*)", text)
        if not m:
            raise Unsupported(f"literal {text}")
        digits, suffix = m.groups()
        value = int(digits, 0) if not re.fullmatch(r"0[0-7]+", digits) else int(digits, 8)
        unsigned = "u" in suffix.lower()
        longish = "l" in suffix.lower()
        decimal = not digits.lower().startswith("0x") and digits != "0" and not digits.startswith("0")
        candidates = []
        if not longish:
            candidates += [IntT(32, False)] if unsigned else ([I32] if decimal else [I32, IntT(32, False)])
        candidates += [U64] if unsigned else ([I64] if decimal else [I64, U64])
        if decimal and not unsigned:
            candidates.append(U64)
        for t in candidates:
            limit = 1 << (t.width - 1 if t.signed else t.width)
            if value < limit:
                return Val(z3.BitVecVal(value, t.width), t)
        raise Unsupported(f"literal too large {text}")

    def global_base(self, name: str):
        m = re.fullmatch(r"(byte|word|dword|qword|xmmword|unk|off|stru|asc)_([0-9A-Fa-f]+)", name)
        if not m or name in self.decl_types:
            return None
        elem = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}.get(m.group(1), 1)
        return Val(z3.BitVecVal(int(m.group(2), 16), 64), PtrT(elem))

    def addr_of(self, env: Env, node) -> Val:
        if isinstance(node, c_ast.ID):
            g = self.global_base(node.name)
            if g is not None:
                return g
            if node.name in self.arrays:
                return self.read_var(env, node.name)
            t = self.decl_types.get(node.name)
            if t is None:
                raise Unsupported(f"address of {node.name}")
            if node.name not in env.vars:
                self.read_var(env, node.name)
            elem = (t.width // 8) if isinstance(t, IntT) else 8
            return Val(z3.BitVec(f"ADDR_{node.name}", 64), PtrT(elem))
        if isinstance(node, c_ast.ArrayRef):
            g = self.global_base(node.name.name) if isinstance(node.name, c_ast.ID) else None
            base = g if g is not None else self.expr(env, node.name)
            if not isinstance(base.t, PtrT):
                raise Unsupported("address of subscript of non-pointer")
            index = self.expr(env, node.subscript)
            return self.ptr_add(base, index, 1)
        if isinstance(node, c_ast.UnaryOp) and node.op == "*":
            return self.expr(env, node.expr)
        raise Unsupported(f"address of {type(node).__name__}")

    def ptr_add(self, ptr: Val, index: Val, sign: int) -> Val:
        idx = convert(index, I64 if isinstance(index.t, PtrT) or index.t.signed else U64).bv
        scaled = idx * ptr.t.elem
        return Val(ptr.bv + scaled if sign > 0 else ptr.bv - scaled, ptr.t)

    def deref_type(self, ptr: Val):
        size = ptr.t.elem
        return {1: IntT(8, False), 2: IntT(16, False), 4: IntT(32, False), 8: U64, 16: IntT(128, False)}[size]

    def lvalue_read(self, env: Env, node) -> Val:
        return self.expr(env, node)

    def assign(self, env: Env, node, value: Val):
        if isinstance(node, c_ast.ID):
            t = self.decl_types.get(node.name)
            if t is None:
                raise Unsupported(f"assign to undeclared {node.name}")
            env.vars[node.name] = convert(value, t)
            return
        if isinstance(node, c_ast.ArrayRef):
            base = self.expr(env, node.name)
            if not isinstance(base.t, PtrT):
                raise Unsupported("subscript of non-pointer")
            addr = self.ptr_add(base, self.expr(env, node.subscript), 1)
            self.store(env, addr.bv, convert(value, self.elem_type(base)))
            return
        if isinstance(node, c_ast.UnaryOp) and node.op == "*":
            ptr = self.expr(env, node.expr)
            if not isinstance(ptr.t, PtrT):
                raise Unsupported("deref of non-pointer")
            self.store(env, ptr.bv, convert(value, self.elem_type(ptr)))
            return
        if isinstance(node, c_ast.FuncCall) and isinstance(node.name, c_ast.ID):
            name = node.name.name
            spec = PART_MACROS.get(name)
            if spec and node.args and len(node.args.exprs) == 1 and isinstance(node.args.exprs[0], c_ast.ID):
                var_name = node.args.exprs[0].name
                var = self.read_var(env, var_name)
                lo, width = part_range(spec, var.width)
                parts = []
                if lo + width < var.width:
                    parts.append(z3.Extract(var.width - 1, lo + width, var.bv))
                parts.append(resize(value.bv, width, False))
                if lo:
                    parts.append(z3.Extract(lo - 1, 0, var.bv))
                env.vars[var_name] = Val(z3.Concat(*parts) if len(parts) > 1 else parts[0], var.t)
                return
        raise Unsupported(f"lvalue {type(node).__name__}")

    def elem_type(self, ptr: Val):
        return self.deref_type(ptr)

    def expr(self, env: Env, node) -> Val:
        method = getattr(self, "e_" + type(node).__name__, None)
        if method is None:
            raise Unsupported(f"expression {type(node).__name__}")
        return method(env, node)

    def e_Constant(self, env, node):
        return self.literal(node)

    def e_ID(self, env, node):
        return self.read_var(env, node.name)

    def e_Cast(self, env, node):
        t = ctype(node.to_type)
        if isinstance(node.to_type.type, c_ast.PtrDecl) and isinstance(node.to_type.type.type, c_ast.FuncDecl):
            t = PtrT(1)
        return convert(self.expr(env, node.expr), t)

    def e_ArrayRef(self, env, node):
        g = self.global_base(node.name.name) if isinstance(node.name, c_ast.ID) else None
        base = g if g is not None else self.expr(env, node.name)
        if not isinstance(base.t, PtrT):
            raise Unsupported("subscript of non-pointer")
        addr = self.ptr_add(base, self.expr(env, node.subscript), 1)
        return self.load(env, addr.bv, self.deref_type(base))

    def e_ExprList(self, env, node):
        value = None
        for item in node.exprs:
            value = self.expr(env, item)
        return value

    def e_Assignment(self, env, node):
        if node.op == "=":
            value = self.expr(env, node.rvalue)
        else:
            value = self.binop(env, node.op[:-1], self.expr(env, node.lvalue), self.expr(env, node.rvalue))
        self.assign(env, node.lvalue, value)
        return self.expr(env, node.lvalue)

    @staticmethod
    def has_side_effects(node) -> bool:
        if isinstance(node, c_ast.Assignment):
            return True
        if isinstance(node, c_ast.UnaryOp) and node.op in ("p++", "p--", "++", "--"):
            return True
        if isinstance(node, c_ast.FuncCall) and not (isinstance(node.name, c_ast.ID) and (node.name.name in PART_MACROS or node.name.name.startswith("__"))):
            return True
        return any(Engine.has_side_effects(child) for _, child in node.children())

    def e_TernaryOp(self, env, node):
        cond = self.truth(self.expr(env, node.cond), "ternary")
        if z3.is_true(cond):
            return self.expr(env, node.iftrue)
        if z3.is_false(cond):
            return self.expr(env, node.iffalse)
        if self.has_side_effects(node.iftrue) or self.has_side_effects(node.iffalse):
            raise Unsupported("side effect inside symbolic ternary branch")
        a, b = self.expr(env, node.iftrue), self.expr(env, node.iffalse)
        if isinstance(a.t, PtrT) or isinstance(b.t, PtrT):
            t = a.t if isinstance(a.t, PtrT) else b.t
        else:
            t = common(a.t, b.t)
        return Val(z3.If(cond, convert(a, t).bv, convert(b, t).bv), t)

    def e_UnaryOp(self, env, node):
        op = node.op
        if op == "&":
            return self.addr_of(env, node.expr)
        if op == "sizeof":
            return Val(z3.BitVecVal(sizeof_type(node.expr), 64), U64)
        if op in ("p++", "p--", "++", "--"):
            old = self.expr(env, node.expr)
            one = Val(z3.BitVecVal(1, 32), I32)
            new = self.binop(env, "+" if "+" in op else "-", old, one)
            self.assign(env, node.expr, new)
            return old if op.startswith("p") else self.expr(env, node.expr)
        value = self.expr(env, node.expr)
        if op == "*":
            if not isinstance(value.t, PtrT):
                raise Unsupported("deref of non-pointer")
            return self.load(env, value.bv, self.deref_type(value))
        if op == "!":
            return cbool(z3.Not(self.truth(value, "not")))
        t = promote(value.t)
        v = convert(value, t)
        if op == "-":
            return Val(-v.bv, t)
        if op == "~":
            return Val(~v.bv, t)
        if op == "+":
            return v
        raise Unsupported(f"unary {op}")

    def binop(self, env, op, a: Val, b: Val) -> Val:
        if op in ("&&", "||"):
            raise AssertionError
        if op in ("+", "-") and (isinstance(a.t, PtrT) or isinstance(b.t, PtrT)):
            if isinstance(a.t, PtrT) and isinstance(b.t, PtrT) and op == "-":
                return Val((a.bv - b.bv) / a.t.elem if a.t.elem > 1 else a.bv - b.bv, I64)
            if isinstance(a.t, PtrT) and not isinstance(b.t, PtrT):
                return self.ptr_add(a, b, 1 if op == "+" else -1)
            if op == "+" and isinstance(b.t, PtrT):
                return self.ptr_add(b, a, 1)
            raise Unsupported("pointer arithmetic")
        if op in ("<<", ">>"):
            t = promote(a.t)
            av = convert(a, t).bv
            bv = resize(convert(b, promote(b.t)).bv, t.width, False)
            if op == "<<":
                return Val(av << bv, t)
            return Val(av >> bv if t.signed else z3.LShR(av, bv), t)
        t = common(a.t, b.t)
        av, bv = convert(a, t).bv, convert(b, t).bv
        if op in ("==", "!=", "<", ">", "<=", ">="):
            if t.signed:
                cond = {"==": av == bv, "!=": av != bv, "<": av < bv, ">": av > bv, "<=": av <= bv, ">=": av >= bv}[op]
            else:
                cond = {"==": av == bv, "!=": av != bv, "<": z3.ULT(av, bv), ">": z3.UGT(av, bv), "<=": z3.ULE(av, bv), ">=": z3.UGE(av, bv)}[op]
            return cbool(self.atomize(cond, op))
        if op == "+": return Val(av + bv, t)
        if op == "-": return Val(av - bv, t)
        if op == "*": return Val(av * bv, t)
        if op == "&": return Val(av & bv, t)
        if op == "|": return Val(av | bv, t)
        if op == "^": return Val(av ^ bv, t)
        if op == "/": return Val(av / bv if t.signed else z3.UDiv(av, bv), t)
        if op == "%": return Val(z3.SRem(av, bv) if t.signed else z3.URem(av, bv), t)
        raise Unsupported(f"binary {op}")

    def e_BinaryOp(self, env, node):
        if node.op in ("&&", "||"):
            left = self.truth(self.expr(env, node.left), node.op)
            if node.op == "&&" and z3.is_false(left):
                return cbool(z3.BoolVal(False))
            if node.op == "||" and z3.is_true(left):
                return cbool(z3.BoolVal(True))
            if self.has_side_effects(node.right):
                raise Unsupported("side effect inside short-circuit operand with symbolic guard")
            right = self.truth(self.expr(env, node.right), node.op)
            return cbool(z3.simplify(z3.And(left, right) if node.op == "&&" else z3.Or(left, right)))
        return self.binop(env, node.op, self.expr(env, node.left), self.expr(env, node.right))

    def e_FuncCall(self, env, node):
        args = node.args.exprs if node.args else []
        if isinstance(node.name, c_ast.ID):
            name = node.name.name
            if name in PART_MACROS:
                if len(args) != 1:
                    raise Unsupported(f"{name} arity")
                v = self.expr(env, args[0])
                spec = PART_MACROS[name]
                lo, width = part_range(spec, v.width)
                if lo + width > v.width:
                    raise Unsupported(f"{name} on {v.width}-bit value")
                return Val(z3.Extract(lo + width - 1, lo, v.bv), IntT(width, spec[2]))
            if name in ("__PAIR64__", "__PAIR128__"):
                width = 32 if name == "__PAIR64__" else 64
                hi, lo = (self.expr(env, a) for a in args)
                return Val(z3.Concat(resize(convert(hi, IntT(width, False)).bv, width, False), resize(lo.bv, width, False)), IntT(2 * width, False))
            if name in ("__CFADD__", "__CFSUB__", "__OFADD__", "__OFSUB__"):
                if len(args) != 2:
                    raise Unsupported(f"{name} with {len(args)} arguments")
                a, b = (self.expr(env, x) for x in args)
                width = max(a.width, b.width)
                av = resize(a.bv, width, isinstance(a.t, IntT) and a.t.signed)
                bv = resize(b.bv, width, isinstance(b.t, IntT) and b.t.signed)
                if name == "__CFADD__":
                    cond = z3.ULT(av + bv, av)
                elif name == "__CFSUB__":
                    cond = z3.ULT(av, bv)
                elif name == "__OFADD__":
                    s = av + bv
                    cond = z3.And((av < 0) == (bv < 0), (s < 0) != (av < 0))
                else:
                    s = av - bv
                    cond = z3.And((av < 0) != (bv < 0), (s < 0) != (av < 0))
                return Val(z3.If(self.atomize(cond, name), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8)), IntT(8, False))
            rot = re.fullmatch(r"__RO([RL])(\d)__", name)
            if rot:
                width = int(rot.group(2)) * 8
                v, n = (self.expr(env, x) for x in args)
                vv = resize(v.bv, width, False)
                nn = resize(n.bv, width, False)
                return Val(z3.RotateRight(vv, nn) if rot.group(1) == "R" else z3.RotateLeft(vv, nn), IntT(width, False))
            if name == "JUMPOUT":
                raise Unsupported("JUMPOUT (Hex-Rays could not follow control flow)")
        # Any other call inside the body: opaque result.
        for a in args:
            self.expr(env, a)
        self.body_calls += 1
        self.caveats.add("body call result opaque; callee assumed not to modify context slots")
        return Val(self.fresh("call"), U64)

    # -- statements
    def contains_return(self, node) -> bool:
        if isinstance(node, c_ast.Return):
            return True
        return any(self.contains_return(child) for _, child in node.children())

    def run(self) -> list[Path_]:
        body = self.func.body.block_items or []
        env = Env()
        return self.exec_list(body, 0, env, z3.BoolVal(True))

    def initial_var(self, name: str) -> Val:
        t = self.decl_types[name]
        if name in self.arrays:
            return Val(z3.BitVec(f"STACK_{name}", 64), t)
        if name == self.ctx_var:
            return Val(self.ctx_sym, t)
        width = 64 if isinstance(t, PtrT) else t.width
        return Val(z3.BitVec(f"in_{name}", width), t)

    def initial_slot(self, off: int) -> z3.BitVecRef:
        tmp = Env()
        return self.ctx_slot(tmp, off // 8)

    def merge(self, cond, e1: Env, e2: Env) -> Env:
        out = Env()
        for name in set(e1.vars) | set(e2.vars):
            a = e1.vars.get(name) or self.initial_var(name)
            b = e2.vars.get(name) or self.initial_var(name)
            out.vars[name] = a if a.bv.eq(b.bv) else Val(z3.If(cond, a.bv, resize(b.bv, a.width, False)), a.t)
        for off in set(e1.ctx) | set(e2.ctx):
            a = e1.ctx.get(off)
            b = e2.ctx.get(off)
            a = a if a is not None else self.initial_slot(off)
            b = b if b is not None else self.initial_slot(off)
            out.ctx[off] = a if a.eq(b) else z3.If(cond, a, b)
        for key in set(e1.stack) & set(e2.stack):
            a, b = e1.stack[key], e2.stack[key]
            out.stack[key] = a if a.eq(b) else z3.If(cond, a, b)
        out.ctx_slot98_unresolved = e1.ctx_slot98_unresolved or e2.ctx_slot98_unresolved
        out.slot98_written = e1.slot98_written or e2.slot98_written
        return out

    def exec_list(self, stmts, index, env: Env, pc) -> list[Path_]:
        while index < len(stmts):
            stmt = stmts[index]
            if isinstance(stmt, c_ast.Return):
                return [self.finish(env, pc, stmt)]
            if index == len(stmts) - 1 and isinstance(stmt, c_ast.FuncCall) and isinstance(stmt.name, c_ast.Cast):
                # void handler: trailing computed tail call '((void (*)(void))expr)();'
                return [self.finish(env, pc, c_ast.Return(stmt))]
            self.current_site = self.site_of(stmt)
            if isinstance(stmt, c_ast.If) and self.contains_return(stmt):
                cond = self.truth(self.expr(env, stmt.cond), "if")
                rest = stmts[index + 1:]
                paths = []
                for branch, c in ((stmt.iftrue, cond), (stmt.iffalse, z3.Not(cond))):
                    c = z3.simplify(c)
                    if z3.is_false(c):
                        continue
                    block = (branch.block_items or []) if isinstance(branch, c_ast.Compound) else ([branch] if branch is not None else [])
                    paths += self.exec_list(block + rest, 0, env.copy(), z3.simplify(z3.And(pc, c)))
                    if len(paths) > self.max_paths:
                        raise Unsupported("path explosion")
                return paths
            if isinstance(stmt, c_ast.Compound):
                stmts = list(stmts[:index]) + (stmt.block_items or []) + list(stmts[index + 1:])
                continue
            self.exec_stmt(env, stmt)
            index += 1
        raise Unsupported("function body ends without return")

    def exec_block(self, env: Env, node):
        if node is None:
            return
        items = node.block_items or [] if isinstance(node, c_ast.Compound) else [node]
        for s in items:
            self.exec_stmt(env, s)

    def site_of(self, node) -> str:
        if node is None or node.coord is None:
            return "?"
        line = node.coord.line - self.prelude_lines - 1
        for k in range(line, min(line + 1, len(self.orig_lines))):
            m = re.search(r"/\*(0x[0-9a-f]+)\*/", self.orig_lines[k])
            if m:
                return m.group(1)
        return f"line{line + 1}"

    def exec_stmt(self, env: Env, stmt):
        self.current_site = self.site_of(stmt)
        if isinstance(stmt, c_ast.Decl):
            if isinstance(stmt.type, c_ast.FuncDecl):
                return
            t = ctype(stmt.type)
            self.decl_types[stmt.name] = t
            if isinstance(stmt.type, c_ast.ArrayDecl):
                self.arrays.add(stmt.name)
            if stmt.init is not None:
                env.vars[stmt.name] = convert(self.expr(env, stmt.init), t)
            return
        if isinstance(stmt, c_ast.If):
            cond = self.truth(self.expr(env, stmt.cond), "if")
            if z3.is_true(cond):
                self.exec_block(env, stmt.iftrue)
                return
            if z3.is_false(cond):
                self.exec_block(env, stmt.iffalse)
                return
            e1, e2 = env.copy(), env.copy()
            self.exec_block(e1, stmt.iftrue)
            self.exec_block(e2, stmt.iffalse)
            # variables first read inside a branch need the same pre-branch symbol
            merged = self.merge(cond, e1, e2)
            env.vars, env.ctx, env.stack, env.ctx_slot98_unresolved, env.slot98_written = merged.vars, merged.ctx, merged.stack, merged.ctx_slot98_unresolved, merged.slot98_written
            return
        if isinstance(stmt, c_ast.EmptyStatement):
            return
        if isinstance(stmt, c_ast.Compound):
            self.exec_block(env, stmt)
            return
        if isinstance(stmt, (c_ast.Assignment, c_ast.FuncCall, c_ast.UnaryOp, c_ast.ExprList, c_ast.BinaryOp, c_ast.Cast)):
            self.expr(env, stmt)
            return
        raise Unsupported(f"statement {type(stmt).__name__}")

    def finish(self, env: Env, pc, stmt: c_ast.Return) -> Path_:
        node = stmt.expr
        if not isinstance(node, c_ast.FuncCall):
            raise Unsupported("return is not an indirect/direct call")
        args = node.args.exprs if node.args else []
        for a in args:
            self.expr(env, a)
        callee = node.name
        target = convert(self.expr(env, callee), U64).bv
        issue = None
        if env.ctx_slot98_unresolved:
            issue = "unresolved context store"
        elif not env.slot98_written:
            issue = "no resolved store to ctx+0x310 (state pointer not linked to x20 context in Hex-Rays output)"
        next_state = self.ctx_slot(env, STATE_SLOT)
        return Path_(pc, z3.simplify(next_state), z3.simplify(target), issue)


PART_MACROS = {
    # name: (kind, index_or_None, signed)  kind: 'lo', 'hi', or fixed index n with part width
    "LOBYTE": ("byte", 0, False), "SLOBYTE": ("byte", 0, True), "HIBYTE": ("byte", "hi", False), "SHIBYTE": ("byte", "hi", True),
    "BYTE1": ("byte", 1, False), "BYTE2": ("byte", 2, False), "BYTE3": ("byte", 3, False), "BYTE4": ("byte", 4, False),
    "BYTE5": ("byte", 5, False), "BYTE6": ("byte", 6, False), "BYTE7": ("byte", 7, False),
    "SBYTE1": ("byte", 1, True), "SBYTE2": ("byte", 2, True), "SBYTE3": ("byte", 3, True),
    "LOWORD": ("word", 0, False), "SLOWORD": ("word", 0, True), "HIWORD": ("word", "hi", False), "SHIWORD": ("word", "hi", True),
    "WORD1": ("word", 1, False), "WORD2": ("word", 2, False), "WORD3": ("word", 3, False),
    "LODWORD": ("dword", 0, False), "SLODWORD": ("dword", 0, True), "HIDWORD": ("dword", "hi", False), "SHIDWORD": ("dword", "hi", True),
    "DWORD1": ("dword", 1, False), "DWORD2": ("dword", 2, False), "DWORD3": ("dword", 3, False),
    "LOQWORD": ("qword", 0, False), "HIQWORD": ("qword", "hi", False),
}
PART_WIDTH = {"byte": 8, "word": 16, "dword": 32, "qword": 64}


def part_range(spec, total_width: int) -> tuple[int, int]:
    kind, index, _signed = spec
    width = PART_WIDTH[kind]
    if index == "hi":
        index = total_width // width - 1
    return index * width, width


# ----------------------------------------------------------------- solving
def enumerate_values(paths: list[Path_], exprs_of, cap: int, timeout_ms: int):
    """AllSAT over all symbols for the tuple returned by exprs_of(path).

    Returns (status, set_of_tuples). status in {'exact', 'cap', 'unknown'}.
    """
    found: set[tuple] = set()
    for path in paths:
        exprs = exprs_of(path)
        outs = [z3.BitVec(f"__out{i}", 64) for i in range(len(exprs))]
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.add(path.cond)
        for o, e in zip(outs, exprs):
            solver.add(o == e)
        for tup in found:
            solver.add(z3.Or(*[o != v for o, v in zip(outs, tup)]))
        while True:
            res = solver.check()
            if res == z3.unsat:
                break
            if res == z3.unknown:
                return "unknown", found
            model = solver.model()
            tup = tuple(model.eval(o, model_completion=True).as_long() for o in outs)
            found.add(tup)
            if len(found) > cap:
                return "cap", found
            solver.add(z3.Or(*[o != v for o, v in zip(outs, tup)]))
    return "exact", found


def analyze_state(source: str, state: int, *, cap: int = 32, timeout_ms: int = 30000) -> dict:
    engine = Engine(source, state)
    paths = engine.run()
    atom_vars = {str(a) for _, a in engine.atoms}
    out = {
        "paths": len(paths),
        "atoms_total": len(engine.atoms),
        "unknown_pointer_stores": engine.unknown_stores,
        "body_calls": engine.body_calls,
        "caveats": sorted(engine.caveats),
    }
    target_vars = set()
    for p in paths:
        target_vars |= free_vars(p.target)
    status_t, targets = enumerate_values(paths, lambda p: [p.target], cap, timeout_ms)
    out["target_status"] = status_t
    out["targets"] = sorted(t[0] for t in targets)
    out["target_free_symbols"] = sorted(v for v in target_vars if v not in atom_vars)
    pair_ok = all(p.next_state_issue is None for p in paths)
    if status_t == "exact" and pair_ok:
        status_p, pairs = enumerate_values(paths, lambda p: [p.next_state, p.target], cap, timeout_ms)
    else:
        status_p, pairs = ("skipped" if status_t == "exact" else "not_attempted"), set()
    out["pair_status"] = status_p if pair_ok else "next_state_unresolved"
    out["next_state_issue"] = sorted({p.next_state_issue for p in paths if p.next_state_issue})
    out["pairs"] = sorted(pairs)
    used = set()
    for p in paths:
        used |= free_vars(p.target) | free_vars(p.next_state) | free_vars(p.cond)
    out["selectors"] = sorted(v for v in used if v in atom_vars)
    state_vars = set()
    for p in paths:
        state_vars |= free_vars(p.next_state)
    out["next_state_free_symbols"] = sorted(v for v in state_vars if v not in atom_vars)
    out["selector_definitions"] = {str(a): engine.atom_names[str(a)] for e, a in engine.atoms if str(a) in out["selectors"]}
    return out


def abbreviate(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."
