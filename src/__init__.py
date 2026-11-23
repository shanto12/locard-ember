"""Locard Ember — Locard's glass-box alert investigator, rebuilt on Muse Ember.

Pipeline: ingest -> investigator -> evidence (verify) -> approvals -> audit_log,
with cost_trace wrapped around every model call. See README.md for the design.
"""
