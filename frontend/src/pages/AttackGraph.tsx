import React, { useEffect, useState, useMemo } from 'react';
import {
  ReactFlow,
  Controls,
  Background,
  MiniMap,
  useNodesState,
  useEdgesState,
  MarkerType,
  Handle,
  Position
} from '@xyflow/react';
import type { Node, Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Server,
  ShieldAlert,
  Search,
  Filter,
  RefreshCw,
  X,
  Database,
  Globe,
  UserCheck
} from 'lucide-react';
import { assetService, relationshipService, attackPathService } from '../services/api';
import type { Asset, Relationship, AttackPath } from '../types';

// Custom Asset Node Component
const CustomAssetNode = ({ data }: { data: any }) => {
  const isSelected = data.isSelected;
  const isHighlighted = data.isHighlighted;
  const isCritical = data.criticality === 'Critical';

  const getBorderColor = () => {
    if (isSelected) return 'border-cyan-400 ring-2 ring-cyan-400/50 shadow-lg shadow-cyan-500/30';
    if (isHighlighted) return 'border-amber-400 ring-2 ring-amber-400/50 shadow-lg shadow-amber-500/30';
    if (isCritical) return 'border-red-500/80 shadow-red-500/20';
    if (data.criticality === 'High') return 'border-orange-500/70';
    return 'border-slate-800';
  };

  const getAssetIcon = (type: string) => {
    if (type.includes('Database')) return <Database className="w-4 h-4 text-purple-400" />;
    if (type.includes('Web')) return <Globe className="w-4 h-4 text-cyan-400" />;
    if (type.includes('Workstation')) return <UserCheck className="w-4 h-4 text-emerald-400" />;
    return <Server className="w-4 h-4 text-blue-400" />;
  };

  return (
    <div className={`px-4 py-3 bg-[#111827] border-2 ${getBorderColor()} rounded-xl w-56 shadow-xl transition-all font-sans relative select-none`}>
      <Handle type="target" position={Position.Top} className="!bg-cyan-500 !w-2.5 !h-2.5" />
      
      {/* Node Header */}
      <div className="flex items-center justify-between mb-1.5">
        <div className="flex items-center space-x-2 truncate">
          <div className="p-1 bg-slate-800 rounded">
            {getAssetIcon(data.asset_type)}
          </div>
          <span className="font-bold text-xs text-white font-mono truncate">{data.hostname}</span>
        </div>
        {isCritical && (
          <span className="text-[9px] font-mono font-bold px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30">
            CRITICAL
          </span>
        )}
      </div>

      {/* Node Body Details */}
      <div className="space-y-1 text-[11px] font-mono text-slate-400">
        <div className="flex justify-between">
          <span>IP:</span>
          <span className="text-slate-200">{data.ip_address}</span>
        </div>
        <div className="flex justify-between">
          <span>Environment:</span>
          <span className="text-slate-300">{data.environment}</span>
        </div>
        {data.vulnerability_count > 0 && (
          <div className="mt-1 pt-1 border-t border-slate-800 flex items-center justify-between text-amber-400">
            <span className="flex items-center gap-1">
              <ShieldAlert className="w-3 h-3" />
              Vulns:
            </span>
            <span className="font-bold">{data.vulnerability_count}</span>
          </div>
        )}
      </div>

      <Handle type="source" position={Position.Bottom} className="!bg-cyan-500 !w-2.5 !h-2.5" />
    </div>
  );
};

const nodeTypes = {
  assetNode: CustomAssetNode,
};

export const AttackGraph: React.FC = () => {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [criticalityFilter, setCriticalityFilter] = useState('All');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchGraphData();
  }, []);

  const fetchGraphData = async () => {
    setLoading(true);
    try {
      const [assetsData, relsData, pathsData] = await Promise.all([
        assetService.getAll(),
        relationshipService.getAll(),
        attackPathService.getAll(),
      ]);
      setAssets(assetsData);

      buildReactFlowGraph(assetsData, relsData, pathsData);
    } catch (err) {
      console.error('Error loading graph:', err);
    } finally {
      setLoading(false);
    }
  };

  const buildReactFlowGraph = (
    assetList: Asset[],
    relList: Relationship[],
    _pathList: AttackPath[],
    selectedId: number | null = null
  ) => {
    const columns: Record<string, number> = {
      Internet: 0,
      'Web Server': 1,
      'Application Server': 2,
      'Employee Workstation': 2,
      'Admin Workstation': 3,
      'API Server': 3,
      'Database': 4,
      'Domain Controller': 4,
    };

    const colCounts: Record<number, number> = { 0: 0, 1: 0, 2: 0, 3: 0, 4: 0 };

    const flowNodes: Node[] = assetList.map((asset) => {
      const colIndex = columns[asset.asset_type] ?? 2;
      const rowIndex = colCounts[colIndex] || 0;
      colCounts[colIndex] = rowIndex + 1;

      const xPos = colIndex * 280 + 50;
      const yPos = rowIndex * 120 + 80;

      return {
        id: String(asset.id),
        type: 'assetNode',
        position: { x: xPos, y: yPos },
        data: {
          id: asset.id,
          hostname: asset.hostname,
          name: asset.name,
          ip_address: asset.ip_address,
          asset_type: asset.asset_type,
          criticality: asset.criticality,
          environment: asset.environment,
          vulnerability_count: asset.vulnerability_count || 0,
          isSelected: asset.id === selectedId,
          isHighlighted: false,
        },
      };
    });

    const flowEdges: Edge[] = relList.map((rel) => {
      const isCriticalEdge = rel.relationship_type.includes('Access') || rel.relationship_type.includes('Trust');
      return {
        id: `e-${rel.source_asset_id}-${rel.destination_asset_id}`,
        source: String(rel.source_asset_id),
        target: String(rel.destination_asset_id),
        label: rel.relationship_type,
        type: 'smoothstep',
        animated: isCriticalEdge,
        style: {
          stroke: isCriticalEdge ? '#ef4444' : '#06b6d4',
          strokeWidth: isCriticalEdge ? 2 : 1.5,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isCriticalEdge ? '#ef4444' : '#06b6d4',
        },
      };
    });

    setNodes(flowNodes);
    setEdges(flowEdges);
  };

  const onNodeClick = (_: React.MouseEvent, node: Node) => {
    const assetId = Number(node.id);
    const asset = assets.find((a) => a.id === assetId) || null;
    setSelectedAsset(asset);

    setNodes((nds) =>
      nds.map((n) => ({
        ...n,
        data: {
          ...n.data,
          isSelected: n.id === node.id,
        },
      }))
    );
  };

  const filteredNodes = useMemo(() => {
    return nodes.filter((node) => {
      const hostname = (node.data.hostname as string) || '';
      const ip = (node.data.ip_address as string) || '';
      const matchesSearch =
        hostname.toLowerCase().includes(searchQuery.toLowerCase()) ||
        ip.includes(searchQuery);
      const matchesCrit = criticalityFilter === 'All' || node.data.criticality === criticalityFilter;
      return matchesSearch && matchesCrit;
    });
  }, [nodes, searchQuery, criticalityFilter]);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-10 h-10 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p className="text-xs font-mono text-cyan-400">Rendering NetworkX Directed Attack Graph...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="h-[calc(100vh-6.5rem)] flex flex-col relative font-sans">
      <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl mb-4 flex flex-wrap items-center justify-between gap-4 z-10">
        <div className="flex items-center space-x-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              placeholder="Search hostname or IP..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono w-56"
            />
          </div>

          <div className="flex items-center space-x-1 bg-slate-950 p-1 border border-slate-800 rounded-lg text-xs font-mono">
            <Filter className="w-3.5 h-3.5 text-slate-400 ml-1.5" />
            <span className="text-slate-400 text-[11px]">Criticality:</span>
            {['All', 'Critical', 'High', 'Medium', 'Low'].map((level) => (
              <button
                key={level}
                onClick={() => setCriticalityFilter(level)}
                className={`px-2 py-0.5 rounded text-[11px] transition-colors ${
                  criticalityFilter === level ? 'bg-cyan-500/20 text-cyan-400 font-bold' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {level}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center space-x-4 text-xs font-mono text-slate-400">
          <div className="flex items-center space-x-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500"></span>
            <span>Critical Path</span>
          </div>
          <div className="flex items-center space-x-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400"></span>
            <span>Trust / Dep</span>
          </div>
          <button
            onClick={fetchGraphData}
            className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg border border-slate-700 transition-colors"
            title="Reset Graph"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          </button>
        </div>
      </div>

      <div className="flex-1 bg-[#0B0F19] border border-slate-800 rounded-xl overflow-hidden relative">
        <ReactFlow
          nodes={filteredNodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          nodeTypes={nodeTypes}
          fitView
          className="bg-[#0B0F19]"
        >
          <Background color="#1f293d" gap={20} size={1} />
          <Controls />
          <MiniMap nodeColor="#1f293d" maskColor="rgba(11, 15, 25, 0.7)" />
        </ReactFlow>

        {selectedAsset && (
          <div className="absolute right-4 top-4 bottom-4 w-80 bg-slate-900/95 border border-slate-800 rounded-xl p-5 backdrop-blur shadow-2xl overflow-y-auto z-20 flex flex-col justify-between">
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center space-x-2">
                  <Server className="w-4 h-4 text-cyan-400" />
                  <h3 className="font-bold text-sm text-white font-mono">{selectedAsset.hostname}</h3>
                </div>
                <button
                  onClick={() => setSelectedAsset(null)}
                  className="text-slate-400 hover:text-white p-1 rounded"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="space-y-2 text-xs font-mono text-slate-300">
                <div className="flex justify-between">
                  <span className="text-slate-400">Name:</span>
                  <span className="font-semibold text-white">{selectedAsset.name}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">IP Address:</span>
                  <span className="text-cyan-400">{selectedAsset.ip_address}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Type:</span>
                  <span>{selectedAsset.asset_type}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">OS:</span>
                  <span>{selectedAsset.operating_system}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Environment:</span>
                  <span>{selectedAsset.environment}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Criticality:</span>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    selectedAsset.criticality === 'Critical' ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-300'
                  }`}>
                    {selectedAsset.criticality}
                  </span>
                </div>
              </div>

              <div className="pt-3 border-t border-slate-800 space-y-2">
                <h4 className="text-xs font-bold text-slate-200 uppercase font-mono flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  Asset Vulnerabilities ({selectedAsset.vulnerability_count || 0})
                </h4>

                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {selectedAsset.vulnerability_count === 0 ? (
                    <p className="text-[11px] text-slate-400 font-mono italic">No open vulnerabilities detected.</p>
                  ) : (
                    <div className="p-2 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-amber-300">
                      Vulnerabilities present on this node can create initial access or lateral movement edges.
                    </div>
                  )}
                </div>
              </div>
            </div>

            <button
              onClick={() => setSelectedAsset(null)}
              className="mt-4 w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg transition-colors"
            >
              Close Drawer
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
