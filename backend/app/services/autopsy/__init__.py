"""Universal static reverse-engineering ("autopsy") engine.

One entry point, :func:`app.services.autopsy.engine.analyze`, accepts *any*
bytes, identifies the real format from magic rather than the file extension,
and runs the deepest analyser available for that family:

* Android APK / AAB  -> binary AndroidManifest, DEX method table, signing
  certificates (v1 PKCS#7 and v2/v3 APK Signing Block), permissions,
  exported components, native libraries, embedded payloads, secrets.
* DEX / JAR / CLASS  -> container and code-table inspection.
* PE / .NET          -> the platform's existing static PE engine.
* ELF / Mach-O       -> headers, segments/sections, dependencies, hardening.
* PDF / OOXML / OLE  -> JavaScript, launch actions, macros, external targets.
* Scripts            -> obfuscation, encoded blobs, download cradles, LOLBins.

The result is not a black-box number. Every finding carries its evidence, and
six independent classifiers vote on the outcome through
:mod:`app.services.autopsy.consensus`. A negative vote from any one classifier
can never erase a critical capability another one observed.

The engine is read-only and never executes the submitted bytes.
"""
from __future__ import annotations

from .engine import analyze
from .formats import formats as format_matrix

__all__ = ["analyze", "format_matrix"]
