import { useMemo, useState } from 'react';
import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { displayText, type GraphData, type GraphEdge, type GraphNode } from './model';

const columns = ['Asset','API','Application','Repository','SBOM','Package','Advisory'];
const colors = ['#5d3977','#24766c','#784580','#635473','#635473','#96500b','#a13852'];

export function ExposureGraph({ data, inspect }: {data:GraphData; inspect:(title:string,id:string)=>void}) {
  const [mode,setMode] = useState('All relationships');
  const [selected,setSelected] = useState<GraphNode | GraphEdge>();
  const {nodes, edges} = useMemo(() => {
    const business = new Set(['Application','Vendor','Business service']);
    const linked = new Set(data.edges.filter(edge => edge.edge_type === 'inferred').flatMap(edge => [edge.source,edge.target]));
    const visible = data.nodes.filter(node => mode === 'All relationships' ||
      (mode === 'Business dependencies' ? business.has(node.kind) : linked.has(node.id)));
    const ids = new Set(visible.map(node => node.id));
    const counts = new Map<string,number>();
    const nodes:Node[] = visible.map(node => {
      const row = counts.get(node.kind) ?? 0;
      counts.set(node.kind,row+1);
      let column = columns.indexOf(node.kind);
      if (node.kind === 'Vendor') column = 4;
      if (node.kind === 'Business service') column = 6;
      const x = (mode === 'Business dependencies' ? ['Application','Vendor','Business service'].indexOf(node.kind) * 255 : column * 235);
      const y = row * 83 + (mode !== 'Business dependencies' && business.has(node.kind) && node.kind !== 'Application' ? 330 : 0);
      const color = node.kind === 'Vendor' ? '#24766c' : node.kind === 'Business service' ? '#784580' : colors[column];
      return { id:node.id, position:{x,y}, sourcePosition:Position.Right, targetPosition:Position.Left,
        data:{ label:<><small style={{color}}>{node.kind}</small><strong>{displayText(node.label)}</strong></> },
        style:{width:195,borderColor:color,borderRadius:10,background:'#ffffff', color:'#2c2033',fontSize:12,textAlign:'left'} };
    });
    const edges:Edge[] = data.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) &&
      (mode !== 'Inferred relationships' || edge.edge_type === 'inferred')).map(edge => ({
      id:edge.id, source:edge.source, target:edge.target,
      markerEnd:{type:MarkerType.ArrowClosed,color:'#805995'}, style:{stroke:'#805995',strokeWidth:2,strokeDasharray:edge.edge_type === 'inferred' ? '7 5' : undefined},
      interactionWidth:20,
    }));
    return {nodes,edges};
  },[data,mode]);

  return <section className="panel graph-panel">
    <div className="section-bar"><div className="legend"><span>━ Observed</span><span>┄ Inferred</span></div>
      <select aria-label="Graph focus" value={mode} onChange={e=>{setMode(e.target.value);setSelected(undefined);}}>
        {['All relationships','Business dependencies','Inferred relationships'].map(item=><option key={item}>{item}</option>)}
      </select>
    </div>
    <div className="graph"><ReactFlow key={mode} nodes={nodes} edges={edges} fitView fitViewOptions={{padding:.17}}
      minZoom={.13} colorMode="light" nodesDraggable={false} onNodeClick={(_,node)=>setSelected(data.nodes.find(item=>item.id===node.id))}
      onEdgeClick={(_,edge)=>setSelected(data.edges.find(item=>item.id===edge.id))}>
      <Background gap={20} color="#dfd3e4" /><Controls showInteractive={false}/>
    </ReactFlow></div>
    <div className="graph-inspector">{selected ? <>
      <div><b>{'kind' in selected ? displayText(selected.label) : selected.relation}</b>
        <p>{'kind' in selected ? selected.kind : selected.edge_type + ' relationship'}</p></div>
      <button className="btn" onClick={()=>inspect('kind' in selected ? displayText(selected.label) : selected.relation, selected.evidence_id)}>View evidence ↗</button>
      </> : <p>Select a node or relationship to inspect its evidence.</p>}</div>
  </section>;
}

