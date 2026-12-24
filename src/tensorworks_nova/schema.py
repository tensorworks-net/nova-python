"""Field types and semantic properties of an index, and the checks that entries have to pass (section 3)."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, get_args

from . import _cbor, _hash
from .errors import ProtocolError
from .version import deceptive

FieldType = Literal["text", "keyword", "integer", "unsigned", "number", "boolean", "date", "timestamp", "reference"]
"""The types that a schema can give to a field."""

Json = Any
"""None, bool, int, float, str, and lists and string-keyed mappings of these."""

MAX_FIELDS = 128
MAX_KEY = 128
MAX_LABEL = 256
MAX_IRI = 4096
MAX_TREE_DEPTH = 6
RESERVED = {"id", "name", "size", "added_at"}
PREFIXES = {
    "dct": "http://purl.org/dc/terms/",
    "schema": "https://schema.org/",
    "dcat": "http://www.w3.org/ns/dcat#",
    "skos": "http://www.w3.org/2004/02/skos/core#",
    "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "sh": "http://www.w3.org/ns/shacl#",
}
_TYPES = set(get_args(FieldType))
_IRI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:(?:[^\x00-\x20<>\"{}|\\^`%\x7f]|%[0-9A-Fa-f]{2})*")
_DATE = re.compile(r"\d{4}-\d\d-\d\d", re.ASCII)
_TIME = re.compile(
    r"(\d{4}-\d\d-\d\d)[Tt ]([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)", re.ASCII
)


def expand(term: str) -> str:
    """Replace a known prefix such as `dct:` by its vocabulary."""
    prefix, colon, name = term.partition(":")
    return PREFIXES[prefix] + name if colon and prefix in PREFIXES else term


def is_iri(text: str) -> bool:
    """Whether text is an absolute IRI that the protocol accepts."""
    return len(text.encode()) <= MAX_IRI and not deceptive(text) and _IRI.fullmatch(text) is not None


def _is_date(text: str) -> bool:
    if not _DATE.fullmatch(text):
        return False
    try:
        dt.date.fromisoformat(text)
    except ValueError:
        return text.startswith("0000-")  # a year that Python does not know
    return True


def _is_timestamp(text: str) -> bool:
    found = _TIME.fullmatch(text)
    return found is not None and _is_date(found[1])


def _is_int(value: Json) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


_CHECKS = {
    "text": lambda v: isinstance(v, str),
    "keyword": lambda v: isinstance(v, str),
    "reference": lambda v: isinstance(v, str) and is_iri(v),
    "integer": lambda v: _is_int(v) and v < 1 << 63,
    "unsigned": lambda v: _is_int(v) and v >= 0,
    "number": lambda v: isinstance(v, float) or _is_int(v),
    "boolean": lambda v: isinstance(v, bool),
    "date": lambda v: isinstance(v, str) and _is_date(v),
    "timestamp": lambda v: isinstance(v, str) and _is_timestamp(v),
}


def field_values(fields: Mapping[str, Json], key: str) -> list[Json]:
    """All values that a schema key or dotted path selects, looking into lists and skipping nulls."""
    path = key.removeprefix("fields.")
    if path in fields:
        return _descend(fields[path], None)
    first, dot, rest = path.partition(".")
    return _descend(fields[first], rest) if dot and first in fields else []


def _descend(value: Json, path: str | None) -> list[Json]:
    if isinstance(value, (list, tuple)):
        return [found for item in value for found in _descend(item, path)]
    if path is not None:
        first, dot, rest = path.partition(".")
        inside = isinstance(value, Mapping) and first in value
        return _descend(value[first], rest if dot else None) if inside else []
    return [] if value is None else [value]


@dataclass(frozen=True, slots=True)
class Property:
    """Maps a field to a property of a public vocabulary.

    Attributes:
        iri: The property, such as `dct:creator`.
        label: A display name.
        required: Every entry needs a value.
        single: Entries have at most one value.
        allowed: If not empty, the only permitted values.
    """

    iri: str
    label: str = ""
    required: bool = False
    single: bool = False
    allowed: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Semantics:
    """The meaning of an index and its fields in terms of public vocabularies.

    Attributes:
        class_iri: What each entry is, such as `schema:Dataset`.
        properties: Meaning of fields. Each needs a type in the schema.
        about: Statements about the index itself.
        source: Hash of the version that a vocabulary was imported from.
    """

    class_iri: str = ""
    properties: Mapping[str, Property] = field(default_factory=dict)
    about: Mapping[str, Json] = field(default_factory=dict)
    source: str | None = None


def _simple_key(name: str) -> bool:
    return (
        0 < len(name.encode()) <= MAX_KEY
        and name not in RESERVED
        and not name.startswith("@")
        and not any(c in ':.<>="' or c.isspace() for c in name)
        and not deceptive(name)
    )


def _items(value: Json) -> list[Json]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return [] if value is None else [value]


@dataclass(frozen=True, slots=True)
class Config:
    """Schema and semantics of an index."""

    schema: Mapping[str, FieldType] = field(default_factory=dict)
    semantics: Semantics = field(default_factory=Semantics)
    depth: int = 1

    def validate(self) -> None:
        """Check the configuration itself.

        Raises:
            ProtocolError: A field name, type or mapping is invalid.
        """
        if not 0 <= self.depth <= MAX_TREE_DEPTH or len(self.schema) > MAX_FIELDS:
            raise ProtocolError(f"a schema has up to {MAX_FIELDS} fields and a tree depth of 0 to {MAX_TREE_DEPTH}")
        for key, kind in self.schema.items():
            if not 0 < len(key.encode()) <= MAX_KEY or key in RESERVED or kind not in _TYPES:
                raise ProtocolError(f"the schema field {key!r} has an invalid name or type")
        self._validate_semantics()
        if len(self.encode()) > _cbor.MAX_OBJECT:
            raise ProtocolError("the schema and semantics are larger than 64 KiB")

    def _validate_semantics(self) -> None:
        semantics = self.semantics
        if semantics.class_iri and not is_iri(expand(semantics.class_iri)):
            raise ProtocolError("the class of the entries is not an IRI")
        if semantics.source is not None and _hash.parse(semantics.source) is None:
            raise ProtocolError("the source of a vocabulary is a version hash")
        seen = set()
        for key, prop in semantics.properties.items():
            iri, kind = expand(prop.iri), self.schema.get(key)
            if kind is None or not _simple_key(key):
                raise ProtocolError(f"the mapped field {key!r} needs a simple name and a type in the schema")
            if not is_iri(iri) or iri in seen:
                raise ProtocolError(f"the property of {key!r} is not an IRI, or is used twice")
            seen.add(iri)
            if len(prop.label.encode()) > MAX_LABEL or deceptive(prop.label):
                raise ProtocolError(f"the label of {key!r} is invalid")
            if prop.allowed and (
                kind not in {"text", "keyword", "reference"}
                or (kind == "reference" and not all(map(is_iri, prop.allowed)))
            ):
                raise ProtocolError(f"the permitted values of {key!r} do not match its type")
        for predicate, value in semantics.about.items():
            if not is_iri(expand(predicate)) or not all(map(_is_statement, _items(value))):
                raise ProtocolError(f"the statement {predicate!r} about the index is invalid")

    def check_fields(self, fields: Mapping[str, Json]) -> None:
        """Check the fields of an entry.

        Raises:
            ProtocolError: A value does not match the schema or semantics.
        """
        for key, kind in self.schema.items():
            if not all(map(_CHECKS[kind], field_values(fields, key))):
                raise ProtocolError(f"the field {key!r} must have the type {kind}")
        for key, prop in self.semantics.properties.items():
            values = _items(fields.get(key))
            if (prop.required and not values) or (prop.single and len(values) > 1):
                raise ProtocolError(f"the field {key!r} needs {'one value' if prop.single else 'a value'}")
            if any(v is None or isinstance(v, (list, tuple, Mapping)) for v in values):
                raise ProtocolError(f"the field {key!r} must contain simple values")
            if prop.allowed and not all(v in prop.allowed for v in values):
                raise ProtocolError(f"the field {key!r} must be one of: {', '.join(prop.allowed)}")

    def encode(self) -> bytes:
        """The stored form, before encryption."""
        properties = {}
        for key, p in self.semantics.properties.items():
            properties[key] = {
                "iri": p.iri,
                "required": p.required,
                "single": p.single,
                "allowed": list(p.allowed),
            } | ({"label": p.label} if p.label else {})
        return _cbor.encode(
            {
                "schema": dict(self.schema),
                "depth": self.depth,
                "semantics": {
                    "class": self.semantics.class_iri,
                    "properties": properties,
                    "about": thaw(self.semantics.about),
                    "source": self.semantics.source,
                },
            }
        )

    @classmethod
    def decode(cls, data: bytes) -> Config:
        """Read and check the stored form."""
        value = _cbor.decode(data)
        try:
            semantics = value["semantics"]
            properties = {
                key: Property(p["iri"], p.get("label", ""), p["required"], p["single"], tuple(p["allowed"]))
                for key, p in semantics["properties"].items()
            }
            config = cls(
                value["schema"],
                Semantics(semantics["class"], properties, semantics["about"], semantics["source"]),
                value["depth"],
            )
            config.validate()
            same = config.encode() == data
        except (KeyError, TypeError, AttributeError) as e:
            raise ProtocolError("the configuration of this index is malformed") from e
        if not same:
            raise ProtocolError("the configuration of this index is malformed")
        return config


def _is_statement(value: Json) -> bool:
    if isinstance(value, Mapping):
        target = value.get("@id")
        return len(value) == 1 and isinstance(target, str) and is_iri(target)
    return isinstance(value, (str, int, float))


def thaw(value: Json) -> Json:
    """Copy a JSON-like value into plain dicts and lists."""
    if isinstance(value, Mapping):
        return {key: thaw(v) for key, v in value.items()}
    return [thaw(v) for v in value] if isinstance(value, (list, tuple)) else value
