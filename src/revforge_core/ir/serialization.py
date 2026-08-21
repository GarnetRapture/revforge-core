"""JSON and JSONL serialization for IR entities and workspaces."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Iterator, Type, TypeVar
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


def serialize_entity(model: BaseModel) -> str:
    """Serialize a single IR entity to a compact JSON string."""
    return model.model_dump_json()


def serialize_entity_dict(model: BaseModel) -> dict[str, Any]:
    """Convert an IR entity to a Python dictionary."""
    return model.model_dump()


def deserialize_entity(cls: Type[T], data: str | bytes | dict[str, Any]) -> T:
    """Deserialize JSON data or dictionary into an IR entity."""
    if isinstance(data, dict):
        return cls.model_validate(data)
    elif isinstance(data, (str, bytes)):
        return cls.model_validate_json(data)
    raise TypeError(f"Unsupported data type for deserialization: {type(data)}")


def write_jsonl(path: Path | str, entities: Iterable[BaseModel]) -> int:
    """Write an iterable of IR entities to a JSONL file."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with dest.open("w", encoding="utf-8") as f:
        for entity in entities:
            f.write(entity.model_dump_json() + "\n")
            count += 1
    return count


def read_jsonl(path: Path | str, model_cls: Type[T]) -> Iterator[T]:
    """Read and deserialize entities from a JSONL file line by line."""
    source = Path(path)
    if not source.exists():
        return
    with source.open("r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                yield model_cls.model_validate_json(stripped)


def dump_run_json(run: BaseModel) -> str:
    """Serialize entire AnalysisRun to formatted JSON."""
    return run.model_dump_json(indent=2)


def load_run_json(json_str: str) -> Any:
    """Deserialize JSON string into an AnalysisRun model."""
    from revforge_core.ir.models import AnalysisRun
    return AnalysisRun.model_validate_json(json_str)

