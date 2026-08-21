"""Graph representation and pathfinding across entities."""

from __future__ import annotations

from collections import deque
from typing import Dict, List, Optional, Set

from revforge_core.ir.models import AnalysisRun


class EntityGraph:
    """Directed graph over all entities and cross-references."""

    def __init__(self, run: AnalysisRun):
        self.run = run
        self.adj: Dict[str, List[str]] = {}
        self._build_graph()

    def _build_graph(self) -> None:
        # 1. Add edges from references
        for ref in self.run.references.values():
            if ref.from_id not in self.adj:
                self.adj[ref.from_id] = []
            self.adj[ref.from_id].append(ref.to_id)

        # 2. Add edges from function caller/callee links
        for func in self.run.functions.values():
            if func.id not in self.adj:
                self.adj[func.id] = []
            for callee_id in func.callee_ids:
                if callee_id not in self.adj[func.id]:
                    self.adj[func.id].append(callee_id)

    def find_shortest_path(self, start_id: str, target_id: str) -> Optional[List[str]]:
        """Find the shortest directed path between two entities using BFS."""
        if start_id == target_id:
            return [start_id]

        queue: deque[List[str]] = deque([[start_id]])
        visited: Set[str] = {start_id}

        while queue:
            path = queue.popleft()
            node = path[-1]

            neighbors = self.adj.get(node, [])
            for neighbor in neighbors:
                if neighbor == target_id or target_id in neighbor:
                    return path + [neighbor]

                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(path + [neighbor])

        return None
