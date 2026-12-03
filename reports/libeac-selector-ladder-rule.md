# Selector ladder in protected `libeac.so` blocks

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`.

Several protected blocks compute their jump address with nested arithmetic selection. A reusable normal form is:

```
value = initial
for each (selector, replacement) in order:
    value += (replacement - value) * selector
```

For selectors constrained to `0` or `1`, the result is the replacement for the **last true selector**, or `initial` if all are false. This holds modulo `2^64`, including wraparound. It is an algebraic control-flow rule; it does not prove which selector combinations are reachable.

An exhaustive Z3 check of every Boolean selector combination established the rule for one through four selectors with arbitrary 64-bit initial and replacement values. The raw exit expression at `0x280960` was checked against a three-selector instance with replacements `base+875038`, `base+846834`, and `base+872842` (`base=context+0x8`). All eight combinations matched.

An independent three-selector expression at `0x1DA22C` also matched for all eight combinations while leaving its residual value symbolic. Its replacements are `base+883074`, `base+851710`, and `base+869222`.

This rule helps normalize the jump expressions in other handlers. Each application still requires exact source expressions, correct selector widths, input-state constraints, and separate validation of context writes and external effects.
