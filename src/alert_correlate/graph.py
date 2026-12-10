"""Entity correlation graph (NetworkX).

Nodes are entities (``src_ip=10.0.0.50``, ``user=admin``, ...).
Edges connect entities that co-occurred in the same incident, weighted by
how many incidents they share. Use it for cross-incident questions like
"show me everything touching 10.0.0.50".
"""

from __future__ import annotations

import networkx as nx

from .models import Incident


def build_graph(incidents: list[Incident]) -> nx.Graph:
    g = nx.Graph()
    for inc in incidents:
        ents = sorted(inc.entities)
        for e in ents:
            g.add_node(e, incidents=0)
        for i, a in enumerate(ents):
            g.nodes[a]["incidents"] += 1
            for b in ents[i + 1 :]:
                if g.has_edge(a, b):
                    g[a][b]["weight"] += 1
                else:
                    g.add_edge(a, b, weight=1, incidents=[inc.rule_id])
    return g


def incidents_for_entity(
    incidents: list[Incident], entity: str
) -> list[Incident]:
    """All incidents whose entity set contains ``entity`` (e.g. ``src_ip=1.2.3.4``)."""
    return [i for i in incidents if entity in i.entities]


def entity_summary(graph: nx.Graph, entity: str) -> dict:
    """Neighbors and edge weights for one entity node."""
    if entity not in graph:
        return {}
    return {
        "entity": entity,
        "neighbors": {
            n: graph[entity][n].get("weight", 1) for n in graph.neighbors(entity)
        },
    }
