"""proofs-B: whole-function typed symbolic execution of Hex-Rays handler pseudocode.

Generalises the config-driven tail pipeline (prove_parsed_handler.py) so that a
batch of protected handlers can be processed without per-handler manual
bindings.  Method, per literal input state S:

* Every statement of the Hex-Rays function (straight-line code plus if/else,
  no loops) is executed symbolically with C integer semantics (declared widths,
  signedness, integer promotions, usual arithmetic conversions, Hex-Rays
  LODWORD/HIDWORD/BYTEn/... macros, __PAIR*__, __CFADD__ ...).
* The context register x20 points to symbolic memory.  Initial slots are free
  64-bit symbols except ctx+0x8 (= -0xB62, the image delta) and ctx+0x310
  (= S).  Reads through any other pointer are fresh free symbols.
* Abstraction: every relational sub-expression (==, <, carry, ...) whose
  operands are not ground after substituting S, and which mentions anything
  other than earlier abstraction variables, is replaced by a free Boolean
  B_i.  Syntactically identical conditions share one B_i.  Replacing a
  sub-term by a free variable can only enlarge the set of outputs, so the
  enumerated set is a conservative superset (same caveat as the existing
  pipeline: Boolean combinations are not shown to be reachable).
* The terminal indirect-call target and the final ctx+0x310 value are then
  enumerated with Z3 all-SAT (blocking clauses) until UNSAT, which proves the
  set is complete for all values of the free symbols and Booleans.

Assumptions (recorded in every result): Hex-Rays pseudocode faithfully
represents the instructions up to the terminal BR; stores through pointers
that are not provably ctx-relative or local do not alias the ctx slots read
later or ctx+0x310 (such stores are counted and reported).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import z3
from pycparser import c_ast, c_parser


class Unsupported(Exception):
    pass


# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class CT:
    kind: str            # 'int' | 'ptr' | 'array' | 'func' | 'void'
    width: int = 64
    signed: bool = False
    elem: "CT | None" = None
    is_bool: bool = False

    @property
    def size(self) -> int:
        return self.width // 8


INT_TYPES = {
    "unsigned long long": (64, False), "long long": (64, True), "signed long long": (64, True),
    "unsigned long": (64, False), "long": (64, True),
    "int": (32, True), "signed int": (32, True), "unsigned int": (32, False), "unsigned": (32, False),
    "short": (16, True), "signed short": (16, True), "unsigned short": (16, False),
    "signed char": (8, True), "unsigned char": (8, False),
    "_BOOL8": (64, True), "_BOOL4": (32, True), "_BOOL1": (8, False), "_BOOL2": (16, True),
    "_BYTE": (8, False), "_WORD": (16, False), "_DWORD": (32, False), "_QWORD": (64, False), "_OWORD": (128, False),
    "__sint128": (128, True), "__uint128": (128, False),
}
INT = CT("int", 32, True)
UINT = CT("int", 32, False)
LL = CT("int", 64, True)
ULL = CT("int", 64, False)
U128 = CT("int", 128, False)
VOID = CT("void", 0)


def int_type(width: int, signed: bool) -> CT:
    return CT("int", width, signed)


PREAMBLE = "".join(f"typedef int {name};\n" for name in (
    "_BOOL8", "_BOOL4", "_BOOL1", "_BOOL2", "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD", "__sint128", "__uint128", "bool"))


def normalize(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    source = re.sub(r"//[^\n]*", "", source)
    for old, new in (
        ("unsigned __int128", "__uint128"), ("signed __int128", "__sint128"), ("__int128", "__sint128"),
        ("unsigned __int64", "unsigned long long"), ("unsigned __int32", "unsigned int"),
        ("unsigned __int16", "unsigned short"), ("unsigned __int8", "unsigned char"),
        ("signed __int64", "signed long long"), ("signed __int8", "signed char"),
        ("__int64", "long long"), ("__int32", "int"), ("__int16", "short"), ("__int8", "char"),
        ("__fastcall", ""), ("__noreturn", ""), ("__cdecl", ""),
    ):
        source = source.replace(old, new)
    return source


# --------------------------------------------------------------------------
# Typed values
# --------------------------------------------------------------------------

@dataclass
class V:
    bv: z3.BitVecRef
    t: CT


def conv_bv(bv: z3.BitVecRef, src_signed: bool, width: int) -> z3.BitVecRef:
    w = bv.size()
    if w == width:
        return bv
    if w > width:
        return z3.Extract(width - 1, 0, bv)
    return z3.SignExt(width - w, bv) if src_signed else z3.ZeroExt(width - w, bv)


def convert(v: V, t: CT) -> V:
    if t.kind == "void":
        return V(z3.BitVecVal(0, 64), VOID)
    width = 64 if t.kind in ("ptr", "array", "func") else t.width
    src_signed = v.t.signed if v.t.kind == "int" else False
    return V(conv_bv(v.bv, src_signed, width), t)


def promote(v: V) -> V:
    if v.t.kind != "int":
        return V(conv_bv(v.bv, False, 64), ULL)
    if v.t.width < 32:
        return convert(v, INT)
    return V(v.bv, int_type(v.t.width, v.t.signed))


def common(a: V, b: V) -> tuple[V, V, CT]:
    a, b = promote(a), promote(b)
    if a.t.width == b.t.width:
        t = int_type(a.t.width, a.t.signed and b.t.signed)
    elif a.t.width > b.t.width:
        t = a.t
    else:
        t = b.t
    return convert(a, t), convert(b, t), t


def bool_val(cond: z3.BoolRef) -> V:
    return V(z3.If(cond, z3.BitVecVal(1, 32), z3.BitVecVal(0, 32)), INT)


def is_ground(expr) -> bool:
    return z3.is_bv_value(expr) or z3.is_true(expr) or z3.is_false(expr)


def free_vars(expression: z3.AstRef) -> set[str]:
    seen = set()
    names = set()
    stack = [expression]
    while stack:
        node = stack.pop()
        identity = node.get_id()
        if identity in seen:
            continue
        seen.add(identity)
        if z3.is_const(node) and node.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            names.add(str(node))
        else:
            stack.extend(node.children())
    return names


# --------------------------------------------------------------------------
# Executor
# --------------------------------------------------------------------------

STATE_OFFSET = 0x310
DELTA = (1 << 64) - 0xB62


class Executor:
    def __init__(self, source_text: str, state: int, *, char_signed: bool = True, abstract: bool = True,
                 ctx_init: bytes | None = None, zero_registers: bool = False,
                 stack_ctx_spills: set[int] | None = None):
        """ctx_init/zero_registers are only used for the concrete cross-check
        against Unicorn (exact, non-abstracted evaluation)."""
        self.state = state
        self.ctx_init = ctx_init
        self.zero_registers = zero_registers
        # SP offsets that machine code fills with the entry x20 (ctx pointer)
        # before x20 is modified; Hex-Rays sometimes elides that spill.
        self.stack_ctx_spills = stack_ctx_spills or set()
        self.used_ctx_spills: set[str] = set()
        self.abstract = abstract
        self.char_signed = char_signed
        text = normalize(source_text)
        if "JUMPOUT" in text:
            raise Unsupported("JUMPOUT in pseudocode (decompilation stops before terminal)")
        if "local variable allocation has failed" in source_text:
            raise Unsupported("Hex-Rays local variable allocation failed")
        body_start = text.index("{")
        header = text[:body_start]
        m = re.search(r"(\w+)\s*\(\s*\)\s*$", header.strip())
        if not m:
            raise Unsupported("unexpected function header")
        code = PREAMBLE + "long long " + m.group(1) + "()\n" + text[body_start:]
        try:
            self.ast = c_parser.CParser().parse(code)
        except Exception as exc:  # pycparser ParseError
            raise Unsupported(f"pycparser: {str(exc)[:120]}")
        self.func = self.ast.ext[-1]
        # x20 context register variable
        ctx_names = re.findall(r"^\s*[^;\n]*?\b(v\d+);\s*//\s*x20\b", source_text, re.M)
        if not ctx_names:
            raise Unsupported("no x20 context variable")
        self.ctx_var = ctx_names[0]
        self.locations = dict(re.findall(r"^\s*[^;\n]*?\b(v\d+)(?:\[\d+\])?;\s*//\s*(.*)$", source_text, re.M))
        self.types: dict[str, CT] = {}
        self.env: dict[str, z3.BitVecRef] = {}
        self.ADDR_CTX = z3.BitVec("addr_ctx", 64)
        self.addr_syms: dict[str, z3.BitVecRef] = {}
        self.ctx: dict[int, z3.BitVecRef] = {}
        self.ctx_reads: set[int] = set()
        self.ctx_writes: set[int] = set()
        self.ctx_havoc = False
        self.fresh_count = 0
        self.unknown_stores = 0
        self.unknown_loads = 0
        self.partial_register_overreads = 0
        self.stack_havocs = 0
        self.bools: dict[int, z3.BoolRef] = {}
        self.bool_desc: dict[str, str] = {}
        self.result_target: list[tuple[z3.BoolRef, z3.BitVecRef]] = []
        self.result_state: list[tuple[z3.BoolRef, z3.BitVecRef]] = []

    # ---------------- helpers
    def stack_offset(self, name: str) -> int | None:
        m = re.match(r"^\[xsp\+([0-9A-Fa-f]+)h?\]", self.locations.get(name, ""))
        if not m:
            return None
        text = m.group(1)
        return int(text, 16) if self.locations[name].split("]")[0].endswith("h") else int(text, 10)

    def is_register(self, name: str) -> bool:
        loc = self.locations.get(name, "")
        return bool(re.match(r"^[xwqdsvbh]\d+\b", loc)) and "[" not in loc

    def fresh(self, prefix: str, width: int) -> z3.BitVecRef:
        self.fresh_count += 1
        return z3.BitVec(f"{prefix}_{self.fresh_count}", width)

    def rel(self, cond: z3.BoolRef) -> z3.BoolRef:
        cond = z3.simplify(cond)
        if is_ground(cond):
            return cond
        if not self.abstract:
            return cond
        names = free_vars(cond)
        if all(name.startswith("B_") for name in names):
            return cond
        key = cond.get_id()
        negated = None
        if z3.is_not(cond):
            key = cond.arg(0).get_id()
            negated = True
        if key not in self.bools:
            var = z3.Bool(f"B_{len(self.bools)}")
            self.bools[key] = var
            base = cond.arg(0) if negated else cond
            self.bool_desc[str(var)] = base.sexpr()[:200]
        var = self.bools[key]
        return z3.Not(var) if negated else var

    def fresh_bool(self, desc: str) -> z3.BoolRef:
        var = z3.Bool(f"B_{len(self.bools)}")
        self.bools[("fresh", len(self.bools))] = var
        self.bool_desc[str(var)] = desc
        return var

    def truth(self, v: V) -> z3.BoolRef:
        return self.rel(v.bv != 0)

    def parse_type(self, node) -> CT:
        if isinstance(node, c_ast.Typename):
            node = node.type
        if isinstance(node, c_ast.TypeDecl):
            names = " ".join(node.type.names)
            if names == "void":
                return VOID
            if names == "bool":
                return CT("int", 8, False, is_bool=True)
            if names == "char":
                return int_type(8, self.char_signed)
            if names not in INT_TYPES:
                raise Unsupported(f"type {names}")
            return int_type(*INT_TYPES[names])
        if isinstance(node, c_ast.PtrDecl):
            inner = node.type
            if isinstance(inner, c_ast.FuncDecl):
                return CT("ptr", 64, False, CT("func", 64))
            return CT("ptr", 64, False, self.parse_type(inner))
        if isinstance(node, c_ast.ArrayDecl):
            return CT("array", 64, False, self.parse_type(node.type))
        if isinstance(node, c_ast.FuncDecl):
            return CT("func", 64)
        raise Unsupported(f"type node {type(node).__name__}")

    def addr_of_var(self, name: str) -> z3.BitVecRef:
        if name == self.ctx_var:
            raise Unsupported("address of ctx variable")
        if name not in self.addr_syms:
            self.addr_syms[name] = z3.BitVec(f"addr_{name}", 64)
        return self.addr_syms[name]

    def read_var(self, name: str) -> V:
        if name not in self.types:
            raise Unsupported(f"undeclared {name}")
        t = self.types[name]
        if t.kind == "array":
            return V(self.addr_of_var(name), CT("ptr", 64, False, t.elem))
        if name not in self.env:
            self.env[name] = self.initial_value(name)
        return V(self.env[name], t)

    def initial_value(self, name: str) -> z3.BitVecRef:
        t = self.types[name]
        width = 64 if t.kind == "ptr" else t.width
        if name == self.ctx_var:
            return self.ADDR_CTX
        spill = self.stack_offset(name)
        if spill is not None and spill in self.stack_ctx_spills and width == 64:
            self.used_ctx_spills.add(name)
            return self.ADDR_CTX
        if self.zero_registers and self.is_register(name):
            return z3.BitVecVal(0, width)
        return z3.BitVec(f"init_{name}", width)

    def write_var(self, name: str, v: V) -> None:
        t = self.types[name]
        if t.kind == "array":
            raise Unsupported("array assignment")
        if name == self.ctx_var:
            raise Unsupported("ctx pointer reassigned")
        if t.is_bool:
            self.env[name] = z3.If(self.truth(v), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
        else:
            self.env[name] = z3.simplify(convert(v, t).bv)

    # ---------------- memory
    def classify(self, addr: z3.BitVecRef):
        off = z3.simplify(addr - self.ADDR_CTX)
        if z3.is_bv_value(off):
            return ("ctx", off.as_long())
        for name, sym in self.addr_syms.items():
            if self.types[name].kind == "array":
                continue
            off = z3.simplify(addr - sym)
            if z3.is_bv_value(off):
                return ("var", name, off.as_long())
        return ("unknown",)

    def ctx_slot(self, index: int) -> z3.BitVecRef:
        if index not in self.ctx:
            self.ctx_reads.add(index)
            if index == STATE_OFFSET // 8:
                self.ctx[index] = z3.BitVecVal(self.state, 64)
            elif index == 1:
                self.ctx[index] = z3.BitVecVal(DELTA, 64)
            elif self.ctx_init is not None and index * 8 + 8 <= len(self.ctx_init):
                self.ctx[index] = z3.BitVecVal(int.from_bytes(self.ctx_init[index * 8:index * 8 + 8], "little"), 64)
            else:
                self.ctx[index] = z3.BitVec(f"ctx_{index * 8:x}", 64)
        return self.ctx[index]

    def load(self, addr: z3.BitVecRef, t: CT) -> V:
        width = 64 if t.kind in ("ptr", "func") else t.width
        kind = self.classify(addr)
        if kind[0] == "ctx":
            off = kind[1]
            if off < 0 or off + width // 8 > 0x340 + 0x100:
                raise Unsupported(f"ctx load out of range {off:#x}")
            pieces = []
            for byte in range(off, off + width // 8, 8 if off % 8 == 0 and width >= 64 else 1):
                pass
            # byte-precise assembly
            bits = []
            for byte in range(off, off + width // 8):
                slot = self.ctx_slot(byte // 8)
                lo = (byte % 8) * 8
                bits.append(z3.Extract(lo + 7, lo, slot))
            value = bits[0] if len(bits) == 1 else z3.Concat(*reversed(bits))
            return V(z3.simplify(value), t)
        if kind[0] == "var":
            _, name, off = kind
            vt = self.types[name]
            cur = self.read_var(name).bv
            if off < 0:
                self.unknown_loads += 1
                return V(self.fresh("stackmem", width), t)
            if off * 8 + width > cur.size():
                if not self.is_register(name) or off * 8 >= cur.size():
                    # access beyond a stack variable's declared extent: unknown stack memory
                    self.unknown_loads += 1
                    return V(self.fresh("stackmem", width), t)
                # bits beyond a register variable's declared width: unknown (sound: free)
                extra = off * 8 + width - cur.size()
                self.partial_register_overreads += 1
                cur = z3.Concat(self.fresh("regbits", extra), cur)
            return V(z3.simplify(z3.Extract(off * 8 + width - 1, off * 8, cur)), t)
        self.unknown_loads += 1
        return V(self.fresh("mem", width), t)

    def store(self, addr: z3.BitVecRef, v: V) -> None:
        t = v.t
        width = 64 if t.kind in ("ptr", "func") else t.width
        kind = self.classify(addr)
        if kind[0] == "ctx":
            off = kind[1]
            if off < 0 or off + width // 8 > 0x340 + 0x100:
                raise Unsupported(f"ctx store out of range {off:#x}")
            for i, byte in enumerate(range(off, off + width // 8)):
                index = byte // 8
                slot = self.ctx_slot(index)
                lo = (byte % 8) * 8
                piece = z3.Extract(i * 8 + 7, i * 8, v.bv)
                parts = []
                if lo + 8 < 64:
                    parts.append(z3.Extract(63, lo + 8, slot))
                parts.append(piece)
                if lo > 0:
                    parts.append(z3.Extract(lo - 1, 0, slot))
                self.ctx[index] = z3.simplify(z3.Concat(*parts) if len(parts) > 1 else parts[0])
                self.ctx_writes.add(index)
            return
        if kind[0] == "var":
            _, name, off = kind
            cur = self.read_var(name).bv
            size = cur.size()
            if off < 0 or off * 8 >= size or off * 8 + width > size:
                if not self.is_register(name):
                    # store spills outside a stack variable: havoc every address-taken stack variable
                    self.stack_havocs += 1
                    self.havoc_stack()
                    return
                if off < 0 or off * 8 >= size:
                    raise Unsupported(f"register partial store out of range {name}+{off}")
                # excess bits of a register write are dropped (later over-reads are free)
                width = size - off * 8
                v = V(z3.Extract(width - 1, 0, v.bv), int_type(width, False))
            parts = []
            if off * 8 + width < size:
                parts.append(z3.Extract(size - 1, off * 8 + width, cur))
            parts.append(v.bv)
            if off > 0:
                parts.append(z3.Extract(off * 8 - 1, 0, cur))
            self.env[name] = z3.simplify(z3.Concat(*parts) if len(parts) > 1 else parts[0])
            return
        # store to unknown memory: check it cannot be a ctx-relative symbolic offset
        off = z3.simplify(addr - self.ADDR_CTX)
        if "addr_ctx" in free_vars(off):
            pass
        if "addr_ctx" in free_vars(addr):
            # symbolic ctx-relative offset: could hit any slot -> havoc
            self.ctx_havoc = True
            for index in list(self.ctx) + [STATE_OFFSET // 8]:
                self.ctx[index] = self.fresh("havoc", 64)
            return
        self.unknown_stores += 1
        self.havoc_stack()

    def havoc_stack(self) -> None:
        for other in list(self.addr_syms):
            if other in self.types and self.types[other].kind != "array" and not self.is_register(other):
                t_other = self.types[other]
                self.env[other] = self.fresh("stackhavoc", 64 if t_other.kind == "ptr" else t_other.width)

    # ---------------- lvalues
    MACROS = {
        "LOBYTE": ("byte", 0), "LOWORD": ("word", 0), "LODWORD": ("dword", 0),
        "HIDWORD": ("dword", 1), "HIWORD": ("hiword", None), "HIBYTE": ("hibyte", None),
    }

    def macro_slice(self, name: str, width_of_arg: int) -> tuple[int, int] | None:
        """Return (lo_bit, width) of a Hex-Rays part macro."""
        m = re.fullmatch(r"(BYTE|WORD|DWORD)(\d+)", name)
        if m:
            unit = {"BYTE": 8, "WORD": 16, "DWORD": 32}[m.group(1)]
            return int(m.group(2)) * unit, unit
        if name in self.MACROS:
            kind, index = self.MACROS[name]
            if kind == "byte":
                return 0, 8
            if kind == "word":
                return 0, 16
            if kind == "dword":
                return index * 32, 32
            if kind == "hiword":
                return width_of_arg - 16, 16
            if kind == "hibyte":
                return width_of_arg - 8, 8
        return None

    def assign(self, lhs, value: V) -> None:
        if isinstance(lhs, c_ast.ID):
            self.write_var(lhs.name, value)
            return
        if isinstance(lhs, c_ast.FuncCall) and isinstance(lhs.name, c_ast.ID):
            args = lhs.args.exprs if lhs.args else []
            if len(args) != 1 or not isinstance(args[0], c_ast.ID):
                raise Unsupported("macro lvalue on non-variable")
            var = args[0].name
            cur = self.read_var(var)
            size = cur.bv.size()
            sl = self.macro_slice(lhs.name.name, size)
            if sl is None:
                raise Unsupported(f"lvalue call {lhs.name.name}")
            lo, width = sl
            if lo + width > size:
                raise Unsupported("macro slice out of range")
            piece = conv_bv(value.bv, value.t.signed if value.t.kind == "int" else False, width)
            parts = []
            if lo + width < size:
                parts.append(z3.Extract(size - 1, lo + width, cur.bv))
            parts.append(piece)
            if lo > 0:
                parts.append(z3.Extract(lo - 1, 0, cur.bv))
            self.env[var] = z3.simplify(z3.Concat(*parts) if len(parts) > 1 else parts[0])
            return
        if isinstance(lhs, c_ast.UnaryOp) and lhs.op == "*":
            ptr = self.expr(lhs.expr)
            elem = self.pointee(ptr)
            self.store(ptr.bv, convert(value, elem))
            return
        if isinstance(lhs, c_ast.ArrayRef):
            addr, elem = self.array_addr(lhs)
            self.store(addr, convert(value, elem))
            return
        raise Unsupported(f"lvalue {type(lhs).__name__}")

    def pointee(self, ptr: V) -> CT:
        if ptr.t.kind not in ("ptr", "array") or ptr.t.elem is None:
            raise Unsupported("deref of non-pointer")
        if ptr.t.elem.kind == "void":
            raise Unsupported("deref of void*")
        return ptr.t.elem

    def array_addr(self, node: c_ast.ArrayRef) -> tuple[z3.BitVecRef, CT]:
        base = self.expr(node.name)
        index = self.expr(node.subscript)
        if base.t.kind not in ("ptr", "array"):
            base, index = index, base
        if base.t.kind not in ("ptr", "array"):
            raise Unsupported("subscript of non-pointer")
        elem = self.pointee(base)
        idx = conv_bv(index.bv, index.t.signed if index.t.kind == "int" else False, 64)
        return z3.simplify(base.bv + idx * elem.size), elem

    # ---------------- expressions
    def constant(self, node: c_ast.Constant) -> V:
        if node.type not in ("int", "long", "long long", "unsigned int", "unsigned long", "unsigned long long"):
            if node.type == "char":
                raise Unsupported("char literal")
        text = node.value
        m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)", text)
        if not m:
            raise Unsupported(f"constant {text}")
        value = int(m.group(1), 0)
        suffix = m.group(2).lower()
        hexa = m.group(1).lower().startswith("0x")
        unsigned = "u" in suffix
        longs = suffix.count("l")
        candidates = []
        if longs == 0:
            candidates = [INT, UINT, LL, ULL] if hexa else [INT, LL, ULL]
        else:
            candidates = [LL, ULL] if hexa else [LL, ULL]
        if unsigned:
            candidates = [t for t in candidates if not t.signed] or [ULL]
        for t in candidates:
            limit = 1 << (t.width - 1 if t.signed else t.width)
            if value < limit:
                return V(z3.BitVecVal(value, t.width), t)
        raise Unsupported(f"constant too large {text}")

    def expr(self, node) -> V:
        if isinstance(node, c_ast.Constant):
            return self.constant(node)
        if isinstance(node, c_ast.ID):
            if node.name in ("true", "false") and node.name not in self.types:
                return V(z3.BitVecVal(int(node.name == "true"), 8), CT("int", 8, False, is_bool=True))
            return self.read_var(node.name)
        if isinstance(node, c_ast.Cast):
            t = self.parse_type(node.to_type)
            v = self.expr(node.expr)
            if t.is_bool:
                return V(z3.If(self.truth(v), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8)), t)
            if t.kind == "func":
                return V(v.bv, t)
            return convert(v, t)
        if isinstance(node, c_ast.ArrayRef):
            addr, elem = self.array_addr(node)
            if elem.kind == "array":
                return V(addr, CT("ptr", 64, False, elem.elem))
            return self.load(addr, elem)
        if isinstance(node, c_ast.UnaryOp):
            return self.unary(node)
        if isinstance(node, c_ast.BinaryOp):
            return self.binary(node)
        if isinstance(node, c_ast.TernaryOp):
            cond = self.truth(self.expr(node.cond))
            if z3.is_true(cond):
                return self.expr(node.iftrue)
            if z3.is_false(cond):
                return self.expr(node.iffalse)
            a = self.expr(node.iftrue)
            b = self.expr(node.iffalse)
            if a.t.kind == "int" and b.t.kind == "int":
                a, b, t = common(a, b)
            else:
                t = a.t if a.t.kind != "int" else b.t
                a, b = V(conv_bv(a.bv, False, 64), t), V(conv_bv(b.bv, False, 64), t)
            return V(z3.If(cond, a.bv, b.bv), t)
        if isinstance(node, c_ast.FuncCall):
            return self.call(node)
        if isinstance(node, c_ast.Assignment):
            raise Unsupported("assignment inside expression")
        raise Unsupported(f"expr node {type(node).__name__}")

    def unary(self, node: c_ast.UnaryOp) -> V:
        op = node.op
        if op == "&":
            target = node.expr
            if isinstance(target, c_ast.ID):
                t = self.types[target.name]
                if t.kind == "array":
                    return V(self.addr_of_var(target.name), CT("ptr", 64, False, t))
                self.read_var(target.name)  # materialise
                return V(self.addr_of_var(target.name), CT("ptr", 64, False, t))
            if isinstance(target, c_ast.ArrayRef):
                addr, elem = self.array_addr(target)
                return V(addr, CT("ptr", 64, False, elem))
            if isinstance(target, c_ast.UnaryOp) and target.op == "*":
                return self.expr(target.expr)
            raise Unsupported("address-of complex expression")
        if op == "*":
            ptr = self.expr(node.expr)
            elem = self.pointee(ptr)
            if elem.kind == "array":
                return V(ptr.bv, CT("ptr", 64, False, elem.elem))
            return self.load(ptr.bv, elem)
        if op in ("p++", "p--", "++", "--"):
            old = self.expr(node.expr)
            one = c_ast.Constant("int", "1")
            value = self.binary(c_ast.BinaryOp("+" if "+" in op else "-", node.expr, one))
            self.assign(node.expr, value)
            return old if op.startswith("p") else self.expr(node.expr)
        v = self.expr(node.expr)
        if op == "!":
            return bool_val(z3.Not(self.truth(v)))
        if op == "sizeof":
            raise Unsupported("sizeof")
        v = promote(v)
        if op == "-":
            return V(-v.bv, v.t)
        if op == "+":
            return v
        if op == "~":
            return V(~v.bv, v.t)
        raise Unsupported(f"unary {op}")

    def binary(self, node: c_ast.BinaryOp) -> V:
        op = node.op
        if op in ("&&", "||"):
            left = self.truth(self.expr(node.left))
            if op == "&&" and z3.is_false(left):
                return bool_val(z3.BoolVal(False))
            if op == "||" and z3.is_true(left):
                return bool_val(z3.BoolVal(True))
            if is_ground(left):
                right = self.truth(self.expr(node.right))
            else:
                # right operand evaluated only when left does not decide: keep its side effects conditional
                saved_env, saved_ctx = dict(self.env), dict(self.ctx)
                right = self.truth(self.expr(node.right))
                taken = left if op == "&&" else z3.Not(left)
                self.env = self.merge(taken, self.env, saved_env, "var")
                self.ctx = self.merge(taken, self.ctx, saved_ctx, "ctx")
            return bool_val(z3.simplify(z3.And(left, right) if op == "&&" else z3.Or(left, right)))
        a = self.expr(node.left)
        b = self.expr(node.right)
        # pointer arithmetic
        if op in ("+", "-") and (a.t.kind in ("ptr", "array") or b.t.kind in ("ptr", "array")):
            if a.t.kind in ("ptr", "array") and b.t.kind in ("ptr", "array"):
                if op != "-":
                    raise Unsupported("ptr + ptr")
                size = self.pointee(a).size
                diff = a.bv - b.bv
                if size != 1:
                    diff = diff / size  # signed exact division
                return V(diff, LL)
            if b.t.kind in ("ptr", "array"):
                if op == "-":
                    raise Unsupported("int - ptr")
                a, b = b, a
            size = self.pointee(a).size if a.t.elem and a.t.elem.kind not in ("func", "void") else 1
            off = conv_bv(b.bv, b.t.signed if b.t.kind == "int" else False, 64) * size
            t = CT("ptr", 64, False, a.t.elem)
            return V(a.bv + off if op == "+" else a.bv - off, t)
        if op in ("<<", ">>"):
            a = promote(a)
            b = promote(b)
            width = a.t.width
            amount = conv_bv(b.bv, False, width) & (width - 1) if width in (32, 64) else conv_bv(b.bv, False, width)
            if op == "<<":
                return V(a.bv << amount, a.t)
            return V(a.bv >> amount if a.t.signed else z3.LShR(a.bv, amount), a.t)
        if a.t.kind != "int":
            a = V(conv_bv(a.bv, False, 64), ULL)
        if b.t.kind != "int":
            b = V(conv_bv(b.bv, False, 64), ULL)
        a, b, t = common(a, b)
        x, y = a.bv, b.bv
        if op == "+":
            return V(x + y, t)
        if op == "-":
            return V(x - y, t)
        if op == "*":
            return V(x * y, t)
        if op == "&":
            return V(x & y, t)
        if op == "|":
            return V(x | y, t)
        if op == "^":
            return V(x ^ y, t)
        if op in ("/", "%"):
            zero = z3.BitVecVal(0, t.width)
            if op == "/":
                q = (x / y) if t.signed else z3.UDiv(x, y)
            else:
                q = z3.SRem(x, y) if t.signed else z3.URem(x, y)
            return V(z3.If(y == zero, zero, q), t)
        if op == "==":
            return bool_val(self.rel(x == y))
        if op == "!=":
            return bool_val(self.rel(z3.Not(x == y)))
        if op in ("<", ">", "<=", ">="):
            if op == ">":
                x, y, op = y, x, "<"
            elif op == ">=":
                x, y, op = y, x, "<="
            if t.signed:
                cond = x < y if op == "<" else x <= y
            else:
                cond = z3.ULT(x, y) if op == "<" else z3.ULE(x, y)
            return bool_val(self.rel(cond))
        raise Unsupported(f"binary {op}")

    def call(self, node: c_ast.FuncCall) -> V:
        if not isinstance(node.name, c_ast.ID):
            raise Unsupported("indirect call in expression")
        name = node.name.name
        args = node.args.exprs if node.args else []
        if len(args) == 1:
            v = self.expr(args[0])
            width = v.bv.size()
            sl = self.macro_slice(name, width)
            if sl is not None:
                lo, w = sl
                if lo + w > width:
                    raise Unsupported(f"{name} slice beyond operand")
                return V(z3.Extract(lo + w - 1, lo, v.bv), int_type(w, False))
        if name in ("__PAIR64__", "__PAIR128__") and len(args) == 2:
            half = 32 if name == "__PAIR64__" else 64
            hi = self.expr(args[0])
            lo = self.expr(args[1])
            return V(z3.Concat(conv_bv(hi.bv, hi.t.signed, half), conv_bv(lo.bv, False, half)), int_type(2 * half, False))
        if name in ("__CFADD__", "__CFSUB__", "__OFSUB__", "__OFADD__") and len(args) == 2:
            a = self.expr(args[0])
            b = self.expr(args[1])
            width = max(a.bv.size(), b.bv.size())
            x = conv_bv(a.bv, a.t.signed, width)
            y = conv_bv(b.bv, b.t.signed, width)
            if name == "__CFADD__":
                cond = z3.ULT(x + y, x)
            elif name == "__CFSUB__":
                cond = z3.ULT(x, y)
            elif name == "__OFSUB__":
                d = x - y
                cond = ((x ^ y) & (x ^ d)) < 0
            else:
                s = x + y
                cond = ((x ^ s) & (y ^ s)) < 0
            return bool_val(self.rel(cond))
        if name in ("__CFSUB__", "__CFADD__") and len(args) == 3:
            # three-operand (with carry-in) form: semantics of the third operand
            # (carry vs borrow) is not pinned down, so only accept it when both
            # readings agree or the result is abstracted anyway.
            a, b, c = (self.expr(arg) for arg in args)
            width = max(a.bv.size(), b.bv.size())
            x = z3.ZeroExt(1, conv_bv(a.bv, a.t.signed, width))
            y = z3.ZeroExt(1, conv_bv(b.bv, b.t.signed, width))
            cin = z3.If(self.truth(c), z3.BitVecVal(1, width + 1), z3.BitVecVal(0, width + 1))
            one = z3.BitVecVal(1, width + 1)
            if name == "__CFSUB__":
                readings = [z3.ULT(x, y + (one - cin)), z3.ULT(x, y + cin)]
            else:
                readings = [z3.Extract(width, width, x + y + cin) == 1, z3.Extract(width, width, x + y + (one - cin)) == 1]
            r0, r1 = (z3.simplify(r) for r in readings)
            if is_ground(r0) and is_ground(r1):
                if not r0.eq(r1):
                    raise Unsupported(f"{name}/3 ground operands with ambiguous carry-in semantics")
                return bool_val(r0)
            names = free_vars(r0) | free_vars(r1)
            if self.abstract and not all(n.startswith("B_") for n in names):
                return bool_val(self.fresh_bool(f"{name}/3 with non-ground operands"))
            raise Unsupported(f"{name}/3 with non-abstracted operands")
        rot = re.fullmatch(r"__RO([RL])(\d)__", name)
        if rot or name == "__builtin_rotateright64":
            a = self.expr(args[0])
            b = self.expr(args[1])
            width = 64 if name == "__builtin_rotateright64" else int(rot.group(2)) * 8
            x = conv_bv(a.bv, a.t.signed, width)
            n = conv_bv(b.bv, False, width)
            right = name == "__builtin_rotateright64" or rot.group(1) == "R"
            return V(z3.RotateRight(x, n) if right else z3.RotateLeft(x, n), int_type(width, False))
        raise Unsupported(f"call {name}/{len(args)}")

    # ---------------- statements
    def run(self) -> None:
        body = self.func.body
        guard = self.block(body.block_items or [], z3.BoolVal(True))
        if not z3.is_false(z3.simplify(guard)):
            raise Unsupported("path reaches end of function without terminal indirect call")

    def block(self, items, guard: z3.BoolRef) -> z3.BoolRef:
        """Execute statements; returns the fallthrough guard."""
        for item in items:
            if z3.is_false(guard):
                return guard
            guard = self.stmt(item, guard)
        return guard

    def stmt(self, node, guard: z3.BoolRef) -> z3.BoolRef:
        if isinstance(node, c_ast.Decl):
            if node.init is not None:
                raise Unsupported("initialised declaration")
            self.types[node.name] = self.parse_type(node.type)
            return guard
        if isinstance(node, c_ast.Assignment):
            if node.op == "=":
                value = self.expr(node.rvalue)
            else:
                binop = c_ast.BinaryOp(node.op[:-1], node.lvalue, node.rvalue)
                value = self.binary(binop)
            self.assign(node.lvalue, value)
            return guard
        if isinstance(node, c_ast.Compound):
            return self.block(node.block_items or [], guard)
        if isinstance(node, c_ast.EmptyStatement):
            return guard
        if isinstance(node, c_ast.If):
            cond = self.truth(self.expr(node.cond))
            if z3.is_true(cond):
                return self.stmt(node.iftrue, guard)
            if z3.is_false(cond):
                return self.stmt(node.iffalse, guard) if node.iffalse is not None else guard
            saved_env, saved_ctx = dict(self.env), dict(self.ctx)
            g_then = self.stmt(node.iftrue, z3.And(guard, cond))
            env_then, ctx_then = self.env, self.ctx
            self.env, self.ctx = dict(saved_env), dict(saved_ctx)
            if node.iffalse is not None:
                g_else = self.stmt(node.iffalse, z3.And(guard, z3.Not(cond)))
            else:
                g_else = z3.And(guard, z3.Not(cond))
            env_else, ctx_else = self.env, self.ctx
            self.env = self.merge(cond, env_then, env_else, "var")
            self.ctx = self.merge(cond, ctx_then, ctx_else, "ctx")
            return z3.simplify(z3.Or(g_then, g_else))
        if isinstance(node, c_ast.Return):
            expr = node.expr
            if not (isinstance(expr, c_ast.FuncCall) and isinstance(expr.name, c_ast.Cast)
                    and self.parse_type(expr.name.to_type).kind == "ptr"
                    and self.parse_type(expr.name.to_type).elem.kind == "func" and not expr.args):
                raise Unsupported("return is not a terminal indirect call")
            target = self.expr(expr.name.expr)
            target_bv = conv_bv(target.bv, target.t.signed if target.t.kind == "int" else False, 64)
            self.result_target.append((guard, z3.simplify(target_bv)))
            self.result_state.append((guard, z3.simplify(self.ctx_slot(STATE_OFFSET // 8))))
            return z3.BoolVal(False)
        if isinstance(node, c_ast.UnaryOp) and node.op in ("++", "--", "p++", "p--"):
            one = c_ast.Constant("int", "1")
            value = self.binary(c_ast.BinaryOp("+" if "+" in node.op else "-", node.expr, one))
            self.assign(node.expr, value)
            return guard
        if isinstance(node, (c_ast.FuncCall, c_ast.UnaryOp, c_ast.BinaryOp, c_ast.Cast, c_ast.ID)):
            raise Unsupported(f"expression statement {type(node).__name__}")
        raise Unsupported(f"statement {type(node).__name__}")

    def merge(self, cond, a: dict, b: dict, kind: str) -> dict:
        out = {}
        for key in set(a) | set(b):
            if key in a and key in b:
                x, y = a[key], b[key]
            elif kind == "ctx":
                # slot materialised on one side only: initial value on the other
                saved = dict(self.ctx)
                self.ctx = a if key not in a else b
                init = self.ctx_slot(key)
                self.ctx = saved
                x = a.get(key, init)
                y = b.get(key, init)
            else:
                # variable assigned in one branch only: other side keeps pre-if value or init
                name = key
                t = self.types[name]
                width = 64 if t.kind == "ptr" else t.width
                default = self.initial_value(name)
                x = a.get(key, default)
                y = b.get(key, default)
            out[key] = x if x.eq(y) else z3.simplify(z3.If(cond, x, y))
        return out

    def outputs(self) -> tuple[z3.BitVecRef, z3.BitVecRef]:
        if not self.result_target:
            raise Unsupported("no terminal indirect call reached")
        target = self.result_target[-1][1]
        state = self.result_state[-1][1]
        for guard, t in reversed(self.result_target[:-1]):
            target = z3.If(guard, t, target)
        for guard, s in reversed(self.result_state[:-1]):
            state = z3.If(guard, s, state)
        return z3.simplify(target), z3.simplify(state)


def enumerate_pairs(target, state, *, limit: int = 32, timeout_ms: int = 60000, pair_mode: bool = True):
    """All-SAT over (state, target).  Returns (status, set)."""
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    found = set()
    while True:
        result = solver.check()
        if result == z3.unknown:
            return "unknown", found
        if result == z3.unsat:
            return "complete", found
        model = solver.model()
        t = model.eval(target, model_completion=True).as_long()
        if pair_mode:
            s = model.eval(state, model_completion=True).as_long()
            found.add((s, t))
            solver.add(z3.Or(target != t, state != s))
        else:
            found.add((None, t))
            solver.add(target != t)
        if len(found) > limit:
            return "unbounded", found
