export type Evidence = { id: string; source: string; timestamp: string; summary: string };
export type Asset = { id: string; host: string; status: string; environment: string; criticality: string; waf: string; tls: string; tech: string[]; confidence: number; source: string; evidence_id: string; first_seen: string; last_seen: string; dns_provider: string; passive_ports: number[]; ip: string | null; asn: string | null; owner: string | null };
export type Endpoint = { id: string; asset_id: string; url: string; protocol: string; version: string; auth: string; docs: string; exposure: string; evidence_id: string };
export type Finding = { id: string; title: string; asset: string; verdict: string; score: number | null; severity: string; confidence: number; evidence_ids: string[]; services: string[]; action: string; vex?: string; cvss?: number; epss?: number; kev?: boolean; cert_in?: string; exception: {reason: string} | null; factors: {name: string; value: number | null; weight: number; points: number | null}[] };
export type Ticket = { id: string; title: string; severity: string; status: string; evidence_ids: string[]; services: string[]; action: string };
export type Change = { id: string; timestamp: string; title: string; detail: string; evidence_id: string };
export type Chain = { packages: {id:string; purl:string; relationship:string; evidence_id:string}[]; vendors: {id:string; name:string; role:string; consumers:string[]; evidence_id:string}[] };
export type GraphNode = { id:string; label:string; kind:string; evidence_id:string };
export type GraphEdge = { id:string; source:string; target:string; relation:string; edge_type:'observed'|'inferred'; evidence_id:string; timestamp:string };
export type GraphData = { nodes:GraphNode[]; edges:GraphEdge[] };
export type Audit = { id:number; timestamp:string; action:string; detail:string };
export type Scope = { id:string; value:string };
export type Overview = { total_assets:number; shadow_assets:number; exposed_non_prod:number; undocumented_apis:number; critical_risks:number; vendor_concentration:number; active_probes_sent:number; passive_only:boolean };
export type Answer = { answer:string; finding_ids:string[]; evidence_citations:Evidence[]; affected_assets:string[]; confidence:number; recommended_actions:string[]; unknowns:string[]; abstained:boolean };

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch('/api' + path, init);
  const result = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(typeof result?.detail === 'string' ? result.detail : 'API request failed (' + response.status + ').');
  }
  return result as T;
}

export function post<T>(path: string, body?: unknown): Promise<T> {
  return api<T>(path, body === undefined ? { method:'POST' } : {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)
  });
}

export function date(iso:string) {
  return new Intl.DateTimeFormat('en', {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}).format(new Date(iso));
}



// Keep stored fixture identifiers unchanged while presenting friendly labels.
const referenceLabels = {
  'QuickKYC Demo': 'QuickKYC',
  'PaySwitch Gateway Demo': 'PaySwitch Gateway',
  'CloudEdge CDN Demo': 'CloudEdge CDN',
  'Imported demo SBOM': 'Imported SBOM',
  'approved demo records': 'available records',
  'from the demo evidence': 'from the available evidence',
  'Demo initialized': 'Workspace initialized',
  'fictional demo account or repository': 'reference account or repository',
} as const;

export function displayText(value: string) {
  for (const [original, label] of Object.entries(referenceLabels)) {
    value = value.replaceAll(original, label);
  }
  return value.replace(/\bsynthetic\b/gi, match => match === 'Synthetic' ? 'Reference' : 'reference');
}
