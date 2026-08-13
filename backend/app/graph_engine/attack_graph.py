import networkx as nx
from typing import List, Dict, Any, Tuple, Optional

class AttackGraphEngine:
    def __init__(self):
        self.graph = nx.DiGraph()
        self.assets_map = {}
        self.vulns_map = {}
        self.relationships_map = {}

    def build_graph(self, assets: List[Any], vulnerabilities: List[Any], relationships: List[Any]):
        """
        Constructs a NetworkX DiGraph from assets, vulnerabilities, and relationships.
        """
        self.graph.clear()
        self.assets_map = {a.id: a for a in assets}
        self.vulns_map = {}
        for v in vulnerabilities:
            if v.asset_id not in self.vulns_map:
                self.vulns_map[v.asset_id] = []
            self.vulns_map[v.asset_id].append(v)
        self.relationships_map = {r.id: r for r in relationships}

        # Add Nodes (Assets)
        for asset in assets:
            asset_vulns = self.vulns_map.get(asset.id, [])
            max_cvss = max([v.cvss_score for v in asset_vulns], default=0.0)
            
            self.graph.add_node(
                asset.id,
                hostname=asset.hostname,
                name=asset.name,
                ip_address=asset.ip_address,
                asset_type=asset.asset_type,
                environment=asset.environment,
                criticality=asset.criticality,
                exposure=asset.exposure,
                is_critical_target=asset.is_critical_target,
                vulnerabilities=asset_vulns,
                max_cvss=max_cvss
            )

        # Add Edges (Relationships)
        for rel in relationships:
            # Only add edge if both source and destination exist in node graph
            if rel.source_asset_id in self.graph and rel.destination_asset_id in self.graph:
                # Calculate edge risk weight (lower weight = easier path for attacker in Dijkstra)
                # Internet-facing/High trust = lower traversal cost for attacker
                weight = rel.risk_weight if rel.risk_weight > 0 else 1.0
                
                self.graph.add_edge(
                    rel.source_asset_id,
                    rel.destination_asset_id,
                    id=rel.id,
                    relationship_type=rel.relationship_type,
                    trust_level=rel.trust_level,
                    network_access=rel.network_access,
                    auth_required=rel.authentication_required,
                    privilege_required=rel.privilege_required,
                    weight=weight
                )

    def get_entry_points() -> List[int]:
        """Returns node IDs of internet-facing or low-security entry points."""

    def find_bfs_reachability(self, start_node_id: int) -> Dict[int, int]:
        """
        Uses BFS to find all reachable nodes and their distance from entry point.
        """
        if start_node_id not in self.graph:
            return {}
        
        distances = nx.single_source_shortest_path_length(self.graph, start_node_id)
        return distances

    def find_dfs_paths(self, start_node_id: int, target_node_id: int, max_depth: int = 6) -> List[List[int]]:
        """
        Uses DFS to find simple paths between start and target bounded by max_depth.
        """
        if start_node_id not in self.graph or target_node_id not in self.graph:
            return []
        
        all_paths = []
        try:
            for path in nx.all_simple_paths(self.graph, source=start_node_id, target=target_node_id, cutoff=max_depth):
                all_paths.append(path)
                if len(all_paths) >= 20:  # Limit total paths per entry/target pair
                    break
        except nx.NetworkXError:
            pass

        return all_paths

    def find_k_shortest_paths(self, start_node_id: int, target_node_id: int, k: int = 5) -> List[List[int]]:
        """
        Finds k weighted shortest paths using Yen's algorithm / shortest_simple_paths.
        """
        if start_node_id not in self.graph or target_node_id not in self.graph:
            return []
        
        paths = []
        try:
            generator = nx.shortest_simple_paths(self.graph, start_node_id, target_node_id, weight="weight")
            for _ in range(k):
                paths.append(next(generator))
        except (nx.NetworkXNoPath, StopIteration, nx.NodeNotFound):
            pass

        return paths

    def enumerate_all_attack_paths(self, max_paths: int = 25, max_depth: int = 6) -> List[Dict[str, Any]]:
        """
        Scans all Internet-Facing entry nodes to all Critical Target assets
        and enumerates realistic attack paths.
        """
        entry_points = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("exposure") == "Internet-Facing" or d.get("max_cvss", 0) >= 7.0
        ]
        
        target_assets = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("is_critical_target") or d.get("criticality") == "Critical"
        ]

        discovered_paths = []
        path_counter = 1

        for entry_id in entry_points:
            for target_id in target_assets:
                if entry_id == target_id:
                    continue

                # Get candidate paths via DFS bounded search & Weighted shortest path
                paths = self.find_dfs_paths(entry_id, target_id, max_depth=max_depth)
                
                for p in paths:
                    if len(p) < 2:
                        continue

                    # Collect edge IDs
                    edge_ids = []
                    for i in range(len(p) - 1):
                        u, v = p[i], p[i+1]
                        if self.graph.has_edge(u, v):
                            edge_ids.append(self.graph[u][v]["id"])

                    # Collect vulnerabilities along the path
                    vulns_used = []
                    for node_id in p:
                        node_vulns = self.vulns_map.get(node_id, [])
                        for v in node_vulns:
                            if v.cvss_score >= 4.0:
                                vulns_used.append(v)

                    discovered_paths.append({
                        "path_id": f"AP-{path_counter:03d}",
                        "entry_point_id": entry_id,
                        "target_asset_id": target_id,
                        "node_ids": p,
                        "edge_ids": edge_ids,
                        "vulnerabilities": vulns_used,
                        "path_length": len(p)
                    })

                    path_counter += 1
                    if len(discovered_paths) >= max_paths:
                        break
            if len(discovered_paths) >= max_paths:
                break

        return discovered_paths
