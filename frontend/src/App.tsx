import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Activity, ArrowDownRight, ArrowRight, Box, Cable, Database, GitFork, Globe2, LayoutDashboard, ListChecks, Radar, Search, Shield, ShieldAlert, Sparkles, Upload, X } from 'lucide-react';
import { ExposureGraph } from './ExposureGraph';
import { api, date, displayText, post, type Answer, type Asset, type Audit, type Chain, type Change, type Endpoint, type Evidence, type Finding, type GraphData, type Overview, type Scope, type Ticket } from './model';

const views = [
  ['Overview',LayoutDashboard], ['Asset inventory',Globe2], ['API inventory',Cable], ['Supply chain',Box],
  ['Risk queue',ShieldAlert], ['Exposure graph',GitFork], ['Change timeline',Activity], ['Scope & audit',ListChecks],
] as const;
type View = typeof views[number][0];

const subtitles:Record<View,string> = {
  'Overview':'Monitor external exposure, software dependencies, and remediation priorities.',
  'Asset inventory':'Review attributed assets and resolve ownership candidates.',
  'API inventory':'Compare endpoint exposure, authentication, and documentation.',
  'Supply chain':'Inspect software inventories and the vendors shared across applications.',
  'Risk queue':'Review priority, applicability, evidence, and remediation.',
  'Exposure graph':'Trace external assets, software packages, vendors, and banking services.',
  'Change timeline':'Follow the events recorded in the supplied snapshots and SBOM imports.',
  'Scope & audit':'Review authorized seeds, approvals, and analyst activity.',
};
const metrics = [
  ['total_assets','External assets','What is exposed?',Globe2,'Asset inventory'],
  ['shadow_assets','Shadow candidates','What is unowned?',Radar,'Asset inventory'],
  ['exposed_non_prod','Exposed non-prod','Where is testing public?',Database,'Asset inventory'],
  ['undocumented_apis','Undocumented APIs','What is missing documentation?',Cable,'API inventory'],
  ['critical_risks','Critical priorities','What needs attention?',ShieldAlert,'Risk queue'],
  ['vendor_concentration','Shared vendors','Where are dependencies shared?',GitFork,'Supply chain'],
] as const;
const prompts = [
  'What should we fix first and why? Explain every score factor.',
  'Which banking services depend on QuickKYC or log4j-core?',
  'Why is uat-payments.demo-bank.example marked Candidate instead of Confirmed?',
  'What changed in our approved external attack surface in the last 24 hours?',
];

type Data = {overview:Overview; assets:Asset[]; endpoints:Endpoint[]; chain:Chain; findings:Finding[];
  graph:GraphData; changes:Change[]; scopes:Scope[]; audit:Audit[]; tickets:Ticket[]};
type Drawer =
  | {type:'asset';id:string}
  | {type:'finding';id:string}
  | {type:'ticket';id:string}
  | {type:'evidence';title:string;items:Evidence[]}
  | {type:'copilot'};
type AssetDetails = Asset & {evidence:Evidence[]};

async function snapshot():Promise<Data> {
  const [overview,assets,endpoints,chain,findings,graph,changes,scopes,audit,tickets] = await Promise.all([
    api<Overview>('/overview'), api<Asset[]>('/assets'), api<Endpoint[]>('/apis'), api<Chain>('/supply-chain'),
    api<Finding[]>('/findings'), api<GraphData>('/graph'), api<Change[]>('/changes'), api<Scope[]>('/scopes'),
    api<Audit[]>('/audit'), api<Ticket[]>('/tickets'),
  ]);
  return {overview,assets,endpoints,chain,findings,graph,changes,scopes,audit,tickets};
}

function Badge({children,tone='neutral'}:{children:ReactNode;tone?:string}) {
  return <span className={'badge '+tone}>{children}</span>;
}
function tone(value:string) {
  if (['Critical','None'].includes(value)) return 'red';
  if (['Candidate','High','Potential','Undocumented','Pending Human Approval'].includes(value)) return 'amber';
  if (['Confirmed','Approved','Production'].includes(value)) return 'green';
  return 'neutral';
}
function Table({headers,children}:{headers:string[];children:ReactNode}) {
  return <div className="table-scroll"><table><thead><tr>{headers.map(title=><th key={title} scope="col">{title}</th>)}</tr></thead>
    <tbody>{children}</tbody></table></div>;
}
function EvidenceList({items}:{items:Evidence[]}) {
  return <div className="stack">{items.map(item=><article className="evidence" key={item.id}>
    <code>{item.id}</code><h4>{displayText(item.source)}</h4><p>{displayText(item.summary)}</p><small>{date(item.timestamp)}</small>
  </article>)}</div>;
}
function Factors({item, compact=false}:{item:Finding;compact?:boolean}) {
  const palette = ['#6b377f','#a261a9','#d65a1b','#237d77','#b27c22','#706788'];
  return <><div className="factor-bar" aria-label="Weighted factor contributions">
    {item.factors.map((factor,i)=>factor.points === null ? null : <span key={factor.name}
      title={factor.name + ': ' + factor.points + ' points'} style={{width:factor.points+'%',background:palette[i]}}/>)}
    </div>{!compact && <div className="factor-list">{item.factors.map((f,i)=><div key={f.name}>
      <span><i style={{background:palette[i]}}/>{f.name}</span>
      <strong>{f.value === null ? 'Unavailable' : f.value.toFixed(2)+' × '+Math.round(f.weight*100)+'% = '+f.points?.toFixed(2)+' pts'}</strong>
    </div>)}</div>}</>;
}
function Timeline({items,inspect}:{items:Change[];inspect:(title:string,id:string)=>void}) {
  return <div className="timeline">{items.length ? items.map(item=><div key={item.id} className="event">
    <span className="event-dot"/><small>{date(item.timestamp)}</small>
    <button className="text-btn" onClick={()=>inspect(item.title,item.evidence_id)}>{item.title}</button>
    <p>{displayText(item.detail)}</p>
  </div>) : <p>No changes in this window.</p>}</div>;
}

export function App() {
  const [data,setData] = useState<Data>();
  const [view,setView] = useState<View>('Overview');
  const [drawer,setDrawer] = useState<Drawer>();
  const [details,setDetails] = useState<AssetDetails>();
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const [busy,setBusy] = useState(false);
  const [search,setSearch] = useState('');
  const [status,setStatus] = useState('');
  const [environment,setEnvironment] = useState('');
  const [criticality,setCriticality] = useState('');
  const [undocumented,setUndocumented] = useState(false);
  const [scope,setScope] = useState('');
  const [reason,setReason] = useState('');
  const [question,setQuestion] = useState('');
  const [answer,setAnswer] = useState<Answer>();
  const [drag,setDrag] = useState(false);

  async function refresh() { setData(await snapshot()); }
  useEffect(()=>{void refresh().catch(err=>setError(err.message));},[]);
  useEffect(()=>{
    if (!drawer) return;
    const onKey = (event:KeyboardEvent)=>{if(event.key==='Escape') setDrawer(undefined);};
    window.addEventListener('keydown',onKey);
    return ()=>window.removeEventListener('keydown',onKey);
  },[drawer]);
  function switchView(next:View) {
    setView(next);setSearch('');setStatus('');setEnvironment('');setCriticality('');setUndocumented(false);setNotice('');
  }
  async function run(action:()=>Promise<void>) {
    setBusy(true);setError('');setNotice('');
    try { await action(); } catch (err) { setError(displayText(err instanceof Error ? err.message : String(err))); }
    finally { setBusy(false); }
  }
  function inspect(title:string,...ids:string[]) {
    void run(async()=>{const items = await Promise.all(ids.map(id=>api<Evidence>('/evidence/'+encodeURIComponent(id))));
      setDrawer({type:'evidence',title,items});});
  }
  function openAsset(id:string) {
    void run(async()=>{setDetails(await api<AssetDetails>('/assets/'+id+'/evidence'));setDrawer({type:'asset',id});});
  }
  function assetDecision(id:string,decision:string) {
    void run(async()=>{await post('/assets/'+id+'/decision',{decision});await refresh();
      setDetails(await api<AssetDetails>('/assets/'+id+'/evidence'));setNotice('Ownership decision recorded.');});
  }
  function draft(id:string) {
    void run(async()=>{const ticket = await post<Ticket>('/findings/'+id+'/ticket-draft');await refresh();
      setDrawer({type:'ticket',id:ticket.id});});
  }
  function query(value:string) {
    if (!value.trim()) return;
    setQuestion(value);
    void run(async()=>{const result = await post<Answer>('/copilot/query',{query:value});setAnswer(result);await refresh();});
  }
  function upload(file?:File) {
    void run(async()=>{
      let result:{added:number;duplicate?:boolean};
      if (file) {
        const body = new FormData();
        body.append('file',file);
        result = await api('/sboms',{method:'POST',body});
      } else {
        result = await post('/sboms/sample');
      }
      await refresh();
      setNotice(result.duplicate ? 'This SBOM was already imported.' : 'SBOM imported. '+result.added+' new packages added.');
    });
  }
  function addScope(event:FormEvent) {
    event.preventDefault();
    void run(async()=>{await post('/scopes',{value:scope});await refresh();setScope('');setNotice('Scope seed recorded.');});
  }
  const finding = drawer?.type==='finding' ? data?.findings.find(item=>item.id===drawer.id) : undefined;
  const ticket = drawer?.type==='ticket' ? data?.tickets.find(item=>item.id===drawer.id) : undefined;
  const now = Date.now();
  const recent = data?.changes.filter(change=>Date.parse(change.timestamp)>=now-86_400_000) ?? [];
  const filtered = (data?.assets ?? []).filter(a=>(!status || a.status===status) &&
    (!environment || a.environment===environment) && (!criticality || a.criticality===criticality) && a.host.includes(search.toLowerCase()));
  const priorities = data?.findings.filter(item=>['Confirmed','Potential'].includes(item.verdict) && !item.exception).slice(0,3) ?? [];

  return <div className="shell">
    <aside className="sidebar">
      <button className="brand" onClick={()=>switchView('Overview')}><span className="brand-icon"><Shield size={22}/></span><div>AU-Kavach<small>Security intelligence</small></div></button>
      <nav aria-label="Main navigation">{views.map(([label,Icon])=><button key={label} className={view===label?'nav active':'nav'}
        aria-current={view===label?'page':undefined} onClick={()=>switchView(label)}><Icon size={17}/><span>{label}</span></button>)}</nav>
      <div className="side-foot"><Shield size={17}/><div><b>Reference workspace</b><small>Sample records</small></div></div>
    </aside>
    <div className="workarea">
      <header className="topbar"><div className="tenant"><LayersIcon/>Banking Security Operations</div>
        <div className="top-actions"><Badge tone="green"><i className="dot"/>Passive mode active · {data?.overview.active_probes_sent ?? '…'} active probes</Badge>
          <button className="btn primary" onClick={()=>{setError('');setNotice('');setDrawer({type:'copilot'});}}><Sparkles size={16}/> AI Copilot</button></div>
      </header>
      <main>
        <div className={view==='Overview' ? 'page-head overview-head' : 'page-head'}><div><h1>{view === 'Overview' ? 'Executive overview' : view}</h1><p>{subtitles[view]}</p></div>
          {view==='Overview' && <button className="btn" onClick={()=>switchView('Exposure graph')}><GitFork size={16}/> Explore graph <ArrowRight size={15}/></button>}</div>
        {!drawer && error && <div role="alert" className="alert error">{error} {!data && <button className="btn" onClick={()=>void run(refresh)}>Retry</button>}</div>}
        {!drawer && notice && <div role="status" className="alert success">{notice}</div>}
        {!data && !error && <div className="panel empty" role="status">Loading security inventory…</div>}
        {data && view==='Overview' && <>
          <div className="metrics">{metrics.map(([key,label,hint,Icon,target])=><button key={key} className="panel metric" onClick={()=>{
            switchView(target);
            if(key==='shadow_assets') setStatus('Candidate');
            if(key==='undocumented_apis') setUndocumented(true);
          }}><span className="metric-top"><Icon size={18}/><ArrowDownRight size={15}/></span>
            <strong>{data.overview[key]}</strong><b>{label}</b><small>{hint}</small></button>)}</div>
          {data.overview.exposed_non_prod>0 && <div className="alert amber alert-row"><ShieldAlert size={20}/><div><b>Public non-production assets</b>
            <p>Review external access to UAT and QA environments.</p></div><button className="btn" onClick={()=>{switchView('Asset inventory');setEnvironment('UAT');}}>Review UAT <ArrowRight size={15}/></button></div>}
          <div className="overview-grid"><section className="panel"><div className="section-bar"><div><h2>Top risk priorities</h2><p>Ordered by weighted risk score</p></div>
            <button className="text-btn link" onClick={()=>switchView('Risk queue')}>Risk queue <ArrowRight size={14}/></button></div>
            {priorities.map(item=><button className="priority" key={item.id} onClick={()=>{setReason('');setDrawer({type:'finding',id:item.id});}}>
              <div className="priority-text"><b>{item.title}</b><small>{item.asset}</small><Factors item={item} compact/></div>
              <div className="priority-score"><strong>{item.score}</strong><Badge tone={tone(item.severity)}>{item.severity}</Badge></div></button>)}
            {!priorities.length && <p className="empty">The active queue is empty.</p>}
          </section><section className="panel"><div className="section-bar"><div><h2>Recent changes</h2><p>Last 24 hours</p></div>
            <button className="text-btn link" onClick={()=>switchView('Change timeline')}>Timeline <ArrowRight size={14}/></button></div>
            <Timeline items={recent.slice(0,4)} inspect={inspect}/></section></div>
        </>}
        {data && view==='Asset inventory' && <section className="panel">
          <div className="filters"><label className="search"><Search size={16}/><input placeholder="Search hostnames" value={search} onChange={e=>setSearch(e.target.value)}/></label>
            <select aria-label="Asset status" value={status} onChange={e=>setStatus(e.target.value)}><option value="">All statuses</option>{['Confirmed','Candidate','Monitor Only','Out of Scope'].map(v=><option key={v}>{v}</option>)}</select>
            <select aria-label="Environment" value={environment} onChange={e=>setEnvironment(e.target.value)}><option value="">All environments</option>{['Production','UAT','QA','Unknown'].map(v=><option key={v}>{v}</option>)}</select>
            <select aria-label="Criticality" value={criticality} onChange={e=>setCriticality(e.target.value)}><option value="">All criticalities</option>{['Tier-1 Critical','High','Medium','Unknown'].map(v=><option key={v}>{v}</option>)}</select></div>
          <Table headers={['Asset','Environment','Ownership','TLS / WAF','Technology','Confidence']}>{filtered.map(a=><tr key={a.id}>
            <td><button className="text-btn" onClick={()=>openAsset(a.id)}>{a.host}</button><small>{a.criticality}</small></td>
            <td><Badge tone={tone(a.environment)}>{a.environment}</Badge></td><td><Badge tone={tone(a.status)}>{a.status}</Badge></td>
            <td>{a.tls}<small>{a.waf}</small></td><td>{a.tech.join(', ') || '—'}</td><td>{a.confidence}%</td></tr>)}
            {!filtered.length && <tr><td colSpan={6}>No matching assets.</td></tr>}</Table>
        </section>}
        {data && view==='API inventory' && <section className="panel"><div className="filters">
          <label className="check"><input type="checkbox" checked={undocumented} onChange={e=>setUndocumented(e.target.checked)}/> Undocumented only</label></div>
          <Table headers={['Endpoint','Protocol','Version','Authentication','Documentation','Exposure']}>
            {data.endpoints.filter(e=>!undocumented || e.docs==='Undocumented').map(e=><tr key={e.id}>
              <td><button className="text-btn" onClick={()=>inspect(e.url,e.evidence_id)}>{e.url.split('://')[1]}</button></td>
              <td><Badge>{e.protocol}</Badge></td><td>{e.version}</td><td><Badge tone={tone(e.auth)}>{e.auth}</Badge></td>
              <td><Badge tone={e.docs.startsWith('Introspection')?'amber':tone(e.docs)}>{e.docs}</Badge></td><td>{e.exposure}</td></tr>)}</Table></section>}
        {data && view==='Supply chain' && <div className="stack">
          <section className={'panel upload '+(drag?'drop-active':'')} onDragOver={event=>{event.preventDefault();setDrag(true);}} onDragLeave={()=>setDrag(false)}
            onDrop={event=>{event.preventDefault();setDrag(false);const file=event.dataTransfer.files[0];if(file && !busy) upload(file);}}>
            <Upload size={25}/><div><h2>Import an SBOM</h2><p>Drop a CycloneDX or SPDX JSON file here.</p></div>
            <label className="btn file-button">Choose file<input type="file" accept=".json,application/json" disabled={busy}
              onChange={e=>{const file=e.currentTarget.files?.[0];e.currentTarget.value='';if(file) upload(file);}}/></label>
            <button className="btn primary" disabled={busy} onClick={()=>upload()}>Load sample SBOM</button>
          </section>
          <section className="panel"><div className="section-bar"><h2>Software packages</h2></div>
            <Table headers={['Package URL','Dependency','Source']}>{data.chain.packages.map(p=><tr key={p.id}>
              <td><code>{p.purl}</code></td><td><Badge>{p.relationship}</Badge></td>
              <td><button className="text-btn link" onClick={()=>inspect(p.purl,p.evidence_id)}>{p.evidence_id}</button></td></tr>)}</Table></section>
          <section className="panel"><div className="section-bar"><h2>Vendor concentration</h2></div>
            <Table headers={['Vendor','Function','Applications','Concentration']}>{data.chain.vendors.map(v=><tr key={v.id}>
              <td><button className="text-btn" onClick={()=>inspect(displayText(v.name),v.evidence_id)}>{displayText(v.name)}</button></td><td>{v.role}</td>
              <td>{v.consumers.join(' · ')}</td><td><Badge tone={v.consumers.length>1?'amber':'neutral'}>{v.consumers.length} {v.consumers.length===1?'consumer':'consumers'}</Badge></td></tr>)}</Table></section>
        </div>}
        {data && view==='Risk queue' && <section className="panel"><Table headers={['Finding','Priority','Confidence','Applicability']}>
          {data.findings.map(f=><tr key={f.id}><td><button className="text-btn" onClick={()=>{setReason('');setDrawer({type:'finding',id:f.id});}}>{f.title}</button><small>{f.asset}</small></td>
            <td><Badge tone={tone(f.severity)}>{f.score ?? '—'} · {f.severity}</Badge></td><td>{f.confidence}%</td>
            <td><Badge tone={tone(f.verdict)}>{f.verdict}</Badge>{f.exception && <small>Exception approved</small>}</td></tr>)}</Table></section>}
        {data && view==='Exposure graph' && <ExposureGraph data={data.graph} inspect={inspect}/>}
        {data && view==='Change timeline' && <section className="panel"><div className="section-bar"><h2>Recorded changes</h2></div><Timeline items={data.changes} inspect={inspect}/></section>}
        {data && view==='Scope & audit' && <div className="stack">
          <section className="panel"><div className="section-bar"><h2>Authorized scope</h2></div>
            <div className="section-body"><div className="chips">{data.scopes.map(s=><Badge key={s.id}>{displayText(s.value)}</Badge>)}</div>
              <form className="inline-form" onSubmit={addScope}><input aria-label="Authorized scope seed" required placeholder="Enter an authorized hostname" value={scope} onChange={e=>setScope(e.target.value)}/><button className="btn primary" disabled={busy}>Add scope seed</button></form></div></section>
          <section className="panel"><div className="section-bar"><h2>Remediation tickets</h2></div>
            <Table headers={['Ticket','Finding','Status']}>{data.tickets.length ? data.tickets.map(t=><tr key={t.id}><td><button className="text-btn" onClick={()=>setDrawer({type:'ticket',id:t.id})}>{t.id}</button></td><td>{t.title}</td><td><Badge tone={tone(t.status)}>{t.status}</Badge></td></tr>) : <tr><td colSpan={3}>No tickets drafted.</td></tr>}</Table></section>
          <section className="panel"><div className="section-bar"><h2>Append-only audit trail</h2><label className="search"><Search size={16}/><input placeholder="Search audit events" value={search} onChange={e=>setSearch(e.target.value)}/></label></div>
            <Table headers={['Timestamp','Action','Details']}>{data.audit.filter(a=>(a.action+' '+a.detail).toLowerCase().includes(search.toLowerCase())).map(a=><tr key={a.id}>
              <td>{date(a.timestamp)}</td><td>{displayText(a.action)}</td><td>{displayText(a.detail)}</td></tr>)}</Table></section>
        </div>}
      </main>
    </div>
    {drawer && <div className="overlay" onMouseDown={e=>{if(e.target===e.currentTarget){setDrawer(undefined);setNotice('');setError('');}}}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label="Details">
        <div className="drawer-head"><div><small>{drawer.type==='copilot'?'Evidence assistant':'Investigation details'}</small>
          <h2>{drawer.type==='asset'?'Asset evidence':drawer.type==='finding'?'Risk breakdown':drawer.type==='ticket'?'Remediation ticket':drawer.type==='copilot'?'AI Copilot':drawer.title}</h2></div>
          <button autoFocus className="icon-btn" aria-label="Close details" onClick={()=>{setDrawer(undefined);setNotice('');setError('');}}><X size={21}/></button></div>
        <div className="drawer-body stack">
          {error && <div className="alert error" role="alert">{error}</div>}{notice && <div className="alert success" role="status">{notice}</div>}
          {drawer.type==='asset' && details && <>
            <h3>{details.host}</h3><div className="chips"><Badge tone={tone(details.status)}>{details.status}</Badge><Badge>{details.environment}</Badge><Badge>{details.confidence}% confidence</Badge></div>
            <dl>{Object.entries({'Owner':details.owner ?? 'Awaiting verification','Criticality':details.criticality,'TLS / WAF':details.tls+' · '+details.waf,'Technology':details.tech.join(', ') || 'Unknown',
              'Network':(details.ip ?? 'Unknown')+' · '+(details.asn ?? 'Unknown'),'Passive port records':details.passive_ports.join(', ') || 'Unavailable','DNS provider':details.dns_provider,
              'First observed':date(details.first_seen),'Last observed':date(details.last_seen)}).map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
            <EvidenceList items={details.evidence}/>
            {['Candidate','Monitor Only'].includes(details.status) && <div className="chips">
              <button className="btn primary" disabled={busy} onClick={()=>assetDecision(details.id,'Confirm')}>Approve ownership</button>
              {details.status!=='Monitor Only' && <button className="btn" disabled={busy} onClick={()=>assetDecision(details.id,'Monitor Only')}>Monitor only</button>}
              <button className="btn" disabled={busy} onClick={()=>assetDecision(details.id,'Mark Out of Scope')}>Mark out of scope</button>
            </div>}
          </>}
          {finding && <>
            <h3>{finding.title}</h3><div className="chips"><Badge tone={tone(finding.severity)}>{finding.score ?? '—'}/100 · {finding.severity}</Badge><Badge tone={tone(finding.verdict)}>{finding.verdict}</Badge></div>
            <div className="section-text"><b>Evidence confidence · {finding.confidence}%</b><progress max={100} value={finding.confidence}/></div>
            <Factors item={finding}/>
            {finding.vex && <div className="section-text"><b>Advisory snapshot</b><p>VEX {finding.vex} · CVSS {finding.cvss} · EPSS {finding.epss} · KEV {finding.kev ? 'Yes' : 'No'}{finding.cert_in ? ' · '+finding.cert_in : ''}</p></div>}
            <div className="section-text"><b>Banking services</b><p>{finding.services.join(' · ')}</p><p>{finding.action}</p></div>
            <div className="chips">{finding.evidence_ids.map(id=><button className="btn" key={id} onClick={()=>inspect(finding.title,id)}>{id}</button>)}</div>
            <button className="btn primary" disabled={busy} onClick={()=>draft(finding.id)}>Draft remediation ticket</button>
            {finding.exception ? <p>Approved exception · {finding.exception.reason}</p> : <form className="stack" onSubmit={event=>{
              event.preventDefault();void run(async()=>{await post('/findings/'+finding.id+'/exception',{reason});await refresh();setNotice('Risk exception approved.');});
            }}><input required minLength={5} maxLength={400} value={reason} onChange={e=>setReason(e.target.value)} placeholder="Enter a reason for a risk exception"/>
              <button className="btn" disabled={busy}>Approve risk exception</button></form>}
          </>}
          {ticket && <>
            <h3>{ticket.title}</h3><div className="chips"><Badge>{ticket.id}</Badge><Badge tone={tone(ticket.status)}>{ticket.status}</Badge></div>
            <div className="section-text"><b>Remediation</b><p>{ticket.action}</p><p>{ticket.services.join(' · ')}</p></div>
            <div className="chips">{ticket.evidence_ids.map(id=><button className="btn" key={id} onClick={()=>inspect(ticket.title,id)}>{id}</button>)}</div>
            {ticket.status!=='Approved' && <button className="btn primary" disabled={busy} onClick={()=>void run(async()=>{
              await post('/tickets/'+ticket.id+'/approve');await refresh();setNotice('Ticket approved and recorded in the audit trail.');
            })}>Approve ticket</button>}
          </>}
          {drawer.type==='evidence' && <EvidenceList items={drawer.items}/>}
          {drawer.type==='copilot' && <>
            <div className="stack prompts">{prompts.map(prompt=><button className="btn" disabled={busy} key={prompt} onClick={()=>query(prompt)}><Sparkles size={14}/>{prompt}</button>)}</div>
            <form className="inline-form" onSubmit={event=>{event.preventDefault();query(question);}}>
              <input aria-label="Ask about security evidence" placeholder="Ask about security evidence…" value={question} maxLength={600} onChange={e=>setQuestion(e.target.value)}/>
              <button className="btn primary" disabled={busy || !question.trim()}>Ask</button></form>
            {busy && <p role="status">Retrieving evidence…</p>}
            {answer && <><div className={'alert '+(answer.abstained?'amber':'')}><b>{answer.abstained?'Evidence unavailable':answer.confidence+'% confidence'}</b><p>{displayText(answer.answer)}</p></div>
              {answer.affected_assets.length>0 && <p>{answer.affected_assets.join(' · ')}</p>}
              {answer.recommended_actions.map(action=><p key={action}>{action}</p>)}
              {answer.unknowns.length>0 && <div><b>Unknowns</b>{answer.unknowns.map(item=><p key={item}>{item}</p>)}</div>}
              <EvidenceList items={answer.evidence_citations}/>
              {answer.finding_ids[0] && <button className="btn primary" disabled={busy} onClick={()=>draft(answer.finding_ids[0])}>Draft ticket for human approval</button>}</>}
          </>}
        </div>
      </aside></div>}
  </div>;
}
function LayersIcon() {return <Shield size={16} aria-hidden="true"/>;}

