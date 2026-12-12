"""
PhishGuard AI crypto engine.

Pure Python on purpose (rule R2): nothing in this package imports FastAPI or
the database, so every cipher can be used and tested on its own.

Sub-packages:
    classical/  hand-written classical ciphers (the lab exercises)
    analysis/   tools for attacking ciphers (frequency analysis, ...)
"""
