"""Self-contained Binary Ninja GUI plugin runtime; imports have no side effects.

The installer supplies a small plugin entry point that starts the server only
inside Binary Ninja's GUI. Neither tests nor ClawMark import the native API.
"""
