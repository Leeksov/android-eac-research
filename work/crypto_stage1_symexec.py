"""SUPERSEDED. An initial concolic ARM64 interpreter was begun here to reduce the MBA
state mixer to a closed form. It was superseded by the cleaner structural decomposition in
crypto_stage1_wide.py / crypto_stage1_fit2.py, which identified the two-layer generator
(64-bit Weyl counter at ctx+0x7100840 feeding a nonlinear mul(0x12FD3B7B)+xorshift mixer that
also folds the plaintext into the 32-bit state at ctx+0x7100838). The exact MBA reduction of
that mixer to one-line algebra remains the open item (see outputs/libeac-crypto-findings.md).
The captured single-iteration trace used for this attempt is crypto_stage1_iter_50.pkl, produced
by crypto_stage1_capture.py.
"""
print(__doc__)
