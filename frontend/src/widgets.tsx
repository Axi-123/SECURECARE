import {useEffect,useState,type FormEvent,type ReactNode} from 'react'
import {ChevronLeft,ChevronRight,Inbox,Search} from 'lucide-react'
import {Button} from './components/ui/button'
import {Modal} from './components/ui/dialog'
import {api,display,title,type Row,type Value} from './api'
export type Column=[string,string]
export function Table({rows,columns,actions,filter,caption}:{rows:Row[];columns:Column[];actions?:(row:Row)=>ReactNode;filter?:string;caption:string}){
 const [q,search]=useState(''),[selected,select]=useState(''),[page,pageTo]=useState(0)
 const found=rows.filter(r=>(!selected||String(r[filter!])===selected)&&columns.some(([k])=>display(k,r[k]).toLowerCase().includes(q.trim().toLowerCase())))
 const last=Math.max(0,Math.ceil(found.length/8)-1),index=Math.min(last,page)
 return <section className="panel"><div className="table-tools"><h2>{caption}</h2><div><label className="search"><Search size={15}/><input aria-label={'Search '+caption} placeholder="Search table" value={q} onChange={e=>{search(e.target.value);pageTo(0)}}/></label>{filter&&<select aria-label={'Filter by '+title(filter)} value={selected} onChange={e=>{select(e.target.value);pageTo(0)}}><option value="">All {title(filter).toLowerCase()}</option>{[...new Set(rows.map(r=>String(r[filter])))].sort().map(v=><option key={v} value={v}>{display(filter,v)}</option>)}</select>}</div></div>
 {found.length?<div className="scroll"><table><caption className="sr-only">{caption}</caption><thead><tr>{columns.map(([k,l])=><th key={k}>{l}</th>)}{actions&&<th>Actions</th>}</tr></thead><tbody>{found.slice(index*8,index*8+8).map((r,i)=><tr key={i}>{columns.map(([k])=><td key={k}>{['status','severity','outcome'].includes(k)?<span className={'badge '+String(r[k]).toLowerCase()}>{display(k,r[k])}</span>:display(k,r[k])}</td>)}{actions&&<td>{actions(r)}</td>}</tr>)}</tbody></table></div>:<div className="empty"><Inbox/><strong>{rows.length?'No matching entries':'No entries yet'}</strong><span>{rows.length?'Change your search or filter.':'Entries appear here when they are available.'}</span></div>}
 <div className="pagination"><span>{found.length?index*8+1:0}–{Math.min(index*8+8,found.length)} of {found.length}</span><div><button aria-label="Previous page" className="icon" disabled={!index} onClick={()=>pageTo(index-1)}><ChevronLeft/></button><button aria-label="Next page" className="icon" disabled={index===last} onClick={()=>pageTo(index+1)}><ChevronRight/></button></div></div></section>
}
export type Field={key:string;label:string;type?:'textarea'|'number';options?:[string,string][];optional?:boolean;initial?:string;min?:number;max?:number;maxLength?:number}
export type Task={title:string;message?:string;fields?:Field[];button:string;run:(values:Record<string,string>)=>Promise<void|string>}
export function ActionDialog({task,close,done}:{task:Task;close:()=>void;done:(s:string)=>void}){
 const [busy,setBusy]=useState(false),[error,setError]=useState('')
 async function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();setError('');setBusy(true);try{const values=Object.fromEntries(new FormData(e.currentTarget)) as Record<string,string>;done(await task.run(values)||'Changes saved.')}catch(err){setError((err as Error).message);setBusy(false)}}
 return <Modal title={task.title} onClose={close} busy={busy}><form onSubmit={submit}>{task.message&&<p>{task.message}</p>}{task.fields?.map(f=><label className="field" key={f.key}>{f.label}{f.options?<select aria-label={f.label} name={f.key} required={!f.optional} defaultValue={f.initial||''}><option value="" disabled>Select an option</option>{f.options.map(([value,label])=><option key={value} value={value}>{label}</option>)}</select>:f.type==='textarea'?<textarea name={f.key} maxLength={f.maxLength||2048} required={!f.optional} defaultValue={f.initial}/>:<input name={f.key} maxLength={f.maxLength||128} type={f.type||'text'} min={f.min} max={f.max} required={!f.optional} defaultValue={f.initial}/>}</label>)}{error&&<p role="alert" className="error">{error}</p>}<div className="dialog-actions"><Button variant="outline" disabled={busy} onClick={close}>Cancel</Button><Button type="submit" disabled={busy}>{busy?'Working…':task.button}</Button></div></form></Modal>
}
function Facts({value}:{value:Row}){return <dl className="facts">{Object.entries(value).map(([k,v])=><div key={k}><dt>{title(k)}</dt><dd><DetailValue name={k} value={v}/></dd></div>)}</dl>}
function DetailValue({name,value}:{name:string;value:Value}){if(Array.isArray(value))return <ul>{value.map((v,i)=><li key={i}><DetailValue name={name} value={v}/></li>)}</ul>;if(value&&typeof value==='object')return <Facts value={value}/>;return <>{display(name,value)}</>}
function ClinicalFindings({data}:{data:Row}){
 const sections:Record<string,Row>={'Observations':{},'Clinical assessment':{},'Treatment and follow-up':{},'Patient details':{}}
 for(const [key,value] of Object.entries(data)){
  const group=/medication|plan|follow_up|prescription/.test(key)?'Treatment and follow-up'
   :/notes|guidance|diagnosis|assessment/.test(key)?'Clinical assessment'
   :/patient_|dob|contact|age$/.test(key)?'Patient details':'Observations'
  sections[group][key]=value
 }
 return <>{Object.entries(sections).filter(([,v])=>Object.keys(v).length).map(([name,v])=>
  <section key={name} className="finding"><h4>{name}</h4><Facts value={v}/></section>)}</>
}
export function RecordDialog({id,close}:{id:string;close:()=>void}){
 const [row,setRow]=useState<Row>(),[error,setError]=useState('')
 useEffect(()=>{let active=true;api<Row>('/records/'+encodeURIComponent(id)).then(r=>{if(active)setRow(r)}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[id])
 const clinical=(row?.payload as Row|undefined)?.clinical_data
 return <Modal title="Clinical record" onClose={close}>{error?<p className="error" role="alert">{error}</p>:!row?<p role="status">Loading record…</p>:<><h3>{String(row.title)}</h3><Facts value={Object.fromEntries(['patient_name','patient_id','record_type','diagnosis','created_at','serving_cloud'].map(k=>[k,row[k]]))}/><h3>Clinical findings</h3>{clinical&&typeof clinical==='object'&&!Array.isArray(clinical)?<ClinicalFindings data={clinical}/>:<p>No clinical findings recorded.</p>}</>}</Modal>
}
