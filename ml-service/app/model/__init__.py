"""Modular PyTorch deepfake image detector package.

Exports are resolved lazily so stdlib-only helpers (e.g., `app.model.manifest_validator`)
can run without installing PyTorch or Pydantic.
"""

from importlib import import_module
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "BaseDetectorAdapter": ("app.model.adapters", "BaseDetectorAdapter"),
    "DeepfakeImageDetector": ("app.model.detector", "DeepfakeImageDetector"),
    "InferenceEngine": ("app.model.inference", "InferenceEngine"),
    "ModelRegistry": ("app.model.registry", "ModelRegistry"),
    "get_adapter": ("app.model.adapters", "get_adapter"),
    "get_default_catalog": ("app.model.adapters", "get_default_catalog"),
}

__all__ = list(_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name), attr_name)
    globals()[name] = value
    return value

