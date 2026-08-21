"""Managed environment analysis plugins (.NET, Java)."""

from revforge_core.plugins.managed.dotnet import DotNetPlugin
from revforge_core.plugins.managed.java import JavaClassPlugin

__all__ = ["DotNetPlugin", "JavaClassPlugin"]
