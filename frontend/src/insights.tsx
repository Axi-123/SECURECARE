import {useState} from 'react'
import {Activity, CalendarDays, Cloud, Download, GitBranch, HeartPulse, ShieldCheck} from 'lucide-react'
import {BarChart, Bar, XAxis, YAxis, ResponsiveContainer, Tooltip, CartesianGrid} from 'recharts'
import {api, display, title, type Row} from './api'
import {Table, type Column} from './widgets'
import {Button} from './components/ui/button'

type OpenRecord = (id: string) => void
const recent = (rows: Row[], key: string) => [...rows].sort((a,b)=>String(b[key]).localeCompare(String(a[key])))
const distinct = (rows:Row[],key:string) => [...new Set(rows.map(r=>String(r[key]??'Unreported')))].sort()

export function Timeline({rows,open}:{rows:Row[];open:OpenRecord}){
 const [all,expand]=useState(false)
 const ordered=recent(rows,'created_at')
 return <section className="panel dossier"><header><HeartPulse/><h2>Health timeline</h2></header>
 <ol className="timeline">{ordered.slice(0,all?undefined:5).map(r=><li key={String(r.record_id)}>
 <time>{display('created_at',r.created_at)}</time><button className="timeline-link" onClick={()=>open(String(r.record_id))}>{String(r.title)}</button>
 <span>{String(r.record_type)} · {String(r.diagnosis)}</span></li>)}</ol>
 {!rows.length&&<p>No authorized encounters yet.</p>}
 {rows.length>5&&<Button variant="ghost" onClick={()=>expand(!all)}>{all?'Show recent':'Show all encounters'}</Button>}</section>
}

export function PatientProfile({patient,records,open,create}:{patient:Row;records:Row[];open:OpenRecord;create:()=>void}){
 const sorted=recent(records,'created_at')
 return <><div className="profile-summary"><div><small>Authorized clinical profile</small><h3>{String(patient.patient_name)}</h3>
 <p>{display('patient_id',patient.patient_id)} · {records.length} encounters</p></div><Button onClick={create}>Add encounter</Button></div>
 <dl className="profile-facts"><div><dt>Clinical specialties</dt><dd>{distinct(records,'record_type').join(', ')}</dd></div>
 <div><dt>Latest encounter</dt><dd>{display('created_at',sorted[0]?.created_at)}</dd></div>
 <div><dt>Recorded diagnoses</dt><dd>{distinct(records,'diagnosis').join(' · ')}</dd></div></dl>
 <Timeline rows={records} open={open}/></>
}

export function ActivityPanel({rows,incidents=false}:{rows:Row[];incidents?:boolean}){
 const [severity,setSeverity]=useState('')
 const entries=recent(rows,'timestamp').filter(r=>!severity||r.severity===severity)
 return <section className="panel dossier"><header>{incidents?<Activity/>:<ShieldCheck/>}<h2>{incidents?'Incident timeline':'Recent access history'}</h2></header>
 {incidents&&<label className="inline-field">Severity<select aria-label="Severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All severities</option>{distinct(rows,'severity').map(x=><option key={x}>{x}</option>)}</select></label>}
 <ol className="timeline">{entries.slice(0,6).map(r=><li key={String(r.alert_id??r.block_index)}>
 <time>{display('timestamp',r.timestamp)}</time><strong>{incidents?String(r.threat_type):display('action',r.action)}</strong>
 <span>{incidents?display('severity',r.severity)+' · '+display('status',r.status):String(r.user_role)+' · '+display('outcome',r.outcome)}</span></li>)}</ol>
 {!entries.length&&<p>No matching activity recorded.</p>}</section>
}

export function NodeExplorer({rows}:{rows:Row[]}){
 const [selected,select]=useState('')
 const node=rows.find(r=>r.provider_name===selected)||rows[0]
 return <section className="panel dossier"><header><Cloud/><h2>Simulated storage network</h2></header>
 <p>Local replicas model cloud storage. Node health and latency describe the simulator.</p>
 <div className="node-grid">{rows.map(r=><button key={String(r.provider_name)} aria-pressed={r===node} onClick={()=>select(String(r.provider_name))}>
 <Cloud/><strong>{String(r.provider_name)}</strong><span className={'badge '+String(r.status).toLowerCase()}>{display('status',r.status)}</span></button>)}</div>
 {node?<dl className="profile-facts"><div><dt>Selected region</dt><dd>{String(node.region)}</dd></div><div><dt>Replica objects</dt><dd>{String(node.stored_objects)}</dd></div><div><dt>Simulated latency</dt><dd>{String(node.latency_ms)} ms</dd></div></dl>:<p>No nodes configured.</p>}</section>
}

const dimensions = [['record_type','Specialty'],['age_group','Age band'],['encounter_year','Encounter year']] as const
const columns:Column[]=[['subject_pseudonym','Subject'],['record_type','Specialty'],['age_group','Age band'],['encounter_year','Year'],['diagnosis_code','Diagnosis code']]
export function CohortExplorer({rows}:{rows:Row[]}){
 const [filters,setFilters]=useState<Record<string,string>>({}),[group,setGroup]=useState('record_type')
 const [busy,working]=useState(false),[message,notify]=useState('')
 const matches=(r:Row)=>dimensions.every(([k])=>!filters[k]||String(r[k]??'Unreported')===filters[k])
 const subset=rows.filter(matches)
 const frequency=new Map<string,number>()
 for(const r of subset){const value=String(r[group]??'Unreported');frequency.set(value,(frequency.get(value)??0)+1)}
 const plot=Array.from(frequency,([name,count])=>({name,count})).sort((a,b)=>b.count-a.count)
 const subjects=distinct(subset,'subject_pseudonym').length
 async function download(){
  working(true);notify('')
  try{
   const authorized=(await api<Row[]>('/research/export')).filter(matches)
   const url=URL.createObjectURL(new Blob([JSON.stringify(authorized,null,2)],{type:'application/json'}))
   const a=document.createElement('a');a.href=url;a.download='securecare-filtered-cohort.json';a.click()
   setTimeout(()=>URL.revokeObjectURL(url),1000);notify(authorized.length+' authorized records exported.')
  }catch(e){notify((e as Error).message)}finally{working(false)}
 }
 return <><section className="panel dossier"><header><GitBranch/><h2>Cohort explorer</h2></header><div className="filter-row">
 {dimensions.map(([k,label])=><label className="field" key={k}>{label}<select aria-label={label} value={filters[k]||''} onChange={e=>{setFilters({...filters,[k]:e.target.value});notify('')}}><option value="">All</option>{distinct(rows,k).map(v=><option key={v}>{v}</option>)}</select></label>)}
 <Button variant="outline" disabled={busy||!subset.length} onClick={download}><Download size={16}/>Export selection</Button></div><p className="cohort-note">Downloads use the specialty, age band and year filters above.</p>
 {message&&<p role="status">{message}</p>}</section>
 <div className="metrics">{[['Matching encounters',subset.length],['Distinct subjects',subjects],['Encounters per subject',subjects?(subset.length/subjects).toFixed(1):'—'],['Coded encounters',subset.filter(r=>r.diagnosis_code).length]].map(([name,value])=><div key={name}><span>{name}</span><strong>{value}</strong></div>)}</div>
 <section className="panel dossier"><header><CalendarDays/><h2>Cohort distribution</h2></header><label className="inline-field">Group distribution by<select value={group} onChange={e=>setGroup(e.target.value)}>{dimensions.map(([k,v])=><option value={k} key={k}>{v}</option>)}</select></label>
 {plot.length?<ResponsiveContainer width="100%" height={Math.max(120,plot.length*32+35)}><BarChart data={plot} layout="vertical" margin={{left:5,right:30}}><CartesianGrid horizontal={false} stroke="#dae5ea"/><XAxis type="number" allowDecimals={false}/><YAxis dataKey="name" type="category" width={114} fontSize={12}/><Tooltip/><Bar dataKey="count" name="Encounters" fill="#167779" maxBarSize={18} radius={[0,4,4,0]}/></BarChart></ResponsiveContainer>:<p>No encounters match these filters.</p>}</section>
 <Table rows={subset} columns={columns} caption="Selected encounters"/></>
}
