"""Ports: what the engine needs, expressed without saying who provides it.

Every port is a Protocol so an adapter needs no base class and tests can pass a
plain object. Dataclasses that describe transfer shapes live here too, because
both the port and its adapters must agree on them.
"""
