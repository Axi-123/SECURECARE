import {useEffect,useState} from 'react'
import {api, type Role} from './api'
import './pilot.css'

type Person={username:string;full_name:string}
type Lab={field:string;unit:string;grade:string;value?:number;report?:string;source?:string}
type Decision={researcher:string;ethics:boolean;hospital:boolean;basis:string;expiry:string;minimum:string;group_size:number;fields:string[];patients:string[]}
type Board={
 notices:{package:string;reason:string;created:string}[]
 researchers?:Person[];providers?:Person[];patients?:string[]
 permissions?:{recipient:string;purpose:string;allowed:number}[]
 queue?:(Lab & {id:number;issue:string;patient:string;priority:number})[]
 study?:Decision
}
type Release={package:string;purpose:string;manifest:{included:number;excluded:Record<string,number>}
 values:(Lab & {date:string;subject?:string;warning?:string;original_entry?:number})[]}
const fields=['Haemoglobin','Glucose']
function Study({board,save}:{board:Board;save:(body:Decision)=>void}){
 const [d,set]=useState<Decision>(board.study??{researcher:'',ethics:false,hospital:false,basis:'pending',expiry:'',minimum:'A',group_size:3,fields:[fields[0]],patients:board.patients??[]})
 function pick(key:'patients'|'fields',v:string){
  const a=d[key]
  return <label key={v}><input type="checkbox" checked={a.includes(v)} onChange={()=>set({...d,[key]:a.includes(v)?a.filter(i=>i!==v):[...a,v]})}/>{v}</label>
 }
 return <form onSubmit={e=>{e.preventDefault();save(d)}}>
 <h3>Research office · LAB-01</h3>
 <div className="pilotRow">
 <label>Investigator<select required value={d.researcher} onChange={e=>set({...d,researcher:e.target.value})}><option value="">Select account</option>{board.researchers?.map(p=><option key={p.username} value={p.username}>{p.full_name}</option>)}</select></label>
 <label>Basis<select value={d.basis} onChange={e=>set({...d,basis:e.target.value})}><option value="pending">Pending</option><option value="consent">Individual consent</option><option value="waiver">Approved waiver</option></select></label>
 <label>First excluded date<input type="date" required value={d.expiry} onChange={e=>set({...d,expiry:e.target.value})}/></label>
 <label>Trust<select value={d.minimum} onChange={e=>set({...d,minimum:e.target.value})}><option value="A">A only</option><option value="B">A and B</option></select></label>
 <label>Minimum per field<input type="number" min="2" max="100" required value={d.group_size||''} onChange={e=>set({...d,group_size:Number(e.target.value)})}/></label>
 </div>
 <div className="pilotRow">{fields.map(v=>pick('fields',v))}</div>
 <div className="pilotRow">{board.patients?.map(v=>pick('patients',v))}</div>
 <div className="pilotRow"><label><input type="checkbox" checked={!!d.ethics} onChange={()=>set({...d,ethics:!d.ethics})}/>Ethics approved</label>
 <label><input type="checkbox" checked={!!d.hospital} onChange={()=>set({...d,hospital:!d.hospital})}/>Hospital approved</label>
 <button disabled={!d.fields.length||!d.patients.length} className="btn primary">Save decision</button></div></form>
}

export function Pilot({role}:{role:Role}){
 const [board,set]=useState<Board>(),[release,show]=useState<Release>(),[msg,note]=useState(''),[err,fail]=useState(''),[busy,wait]=useState(false)
 async function run(path='',body?:unknown){
  wait(true);note('');fail('');show(undefined)
  try{
   if(path){
    const r=await api<Release & {status?:string}>('/pilot/'+path,'POST',body)
    if(r.package)show(r)
    else note(r.status??'Saved')
   }
   set(await api<Board>('/pilot'))
  }catch(e){fail((e as Error).message)}finally{wait(false)}
 }
 useEffect(()=>{void run()},[])
 return <section className="panel labPilot">
 <div className="pilotRow"><h2>Lab exchange</h2><button className="btn outline-btn" disabled={busy} onClick={()=>run()}>Refresh</button></div>
 <p>Synthetic reports only. Permissions here are separate from encounter sharing and exports. Withdrawal blocks future access. Previous downloads cannot be recalled.</p>
 {busy&&<p role="status">Updating…</p>}{err&&<p role="alert" className="error">{err}</p>}{msg&&<p role="status" className="success">{msg}</p>}
 {board&&<fieldset disabled={busy}>
 {board.notices.map(n=><p key={n.package+n.reason} className="labWarning">{n.created} UTC · {n.reason} · Stop using package {n.package} and request a new copy.</p>)}
 {role==='Patient'&&<>
 <h3>Submit a synthetic result</h3><form className="pilotRow" onSubmit={e=>{e.preventDefault();const f=new FormData(e.currentTarget);run('entry',{field:f.get('field'),value:Number(f.get('value'))})}}>
 <select name="field" aria-label="Test">{fields.map((f,i)=><option key={f} value={f}>{f} ({i?'mg/dL':'g/dL'})</option>)}</select>
 <input name="value" aria-label="Result" type="number" required min="0" max="10000" step="any"/><button className="btn primary">Send for review</button></form>
 <h3>Lab permissions</h3>
 {[{username:'LAB-01',full_name:'Study LAB-01'},...board.providers??[]].map(p=>{
 const purpose=p.username==='LAB-01'?'study':'care',current=board.permissions?.find(r=>r.recipient===p.username&&r.purpose===purpose)
 return <div key={p.username} className="pilotRow"><strong>{p.full_name}</strong>{current?.allowed?'Granted':current?'Withdrawn':'No decision'}
 {[true,false].map(allowed=><button className="btn outline-btn" key={String(allowed)} disabled={current?.allowed===Number(allowed)} onClick={()=>run('permission',{purpose,recipient:p.username,allowed})}>{allowed?'Grant':'Withdraw'}</button>)}</div>})}</>}
 {role==='Administrator'&&<>
 <Study board={board} key={JSON.stringify(board.study)} save={d=>run('study',d)}/>
 <h3>Records office · review queue</h3><p>D requires matching. C requires checking. A is lab verified and B is manually verified. Rejected values stay in the audit history.</p>
 <div className="scroll"><table><thead><tr><th>Report / source</th><th>Patient</th><th>Result</th><th>Grade</th><th>Review</th></tr></thead><tbody>
 {board.queue?.map(r=>{
 const path='review/'+r.id
 return <tr key={r.id}><td>{r.report?.slice(0,10)} · {r.source}<br/>{r.issue}</td><td>{r.patient}</td><td>{r.field}<br/>{r.value} {r.unit}</td><td>{r.grade}</td><td>
 <div className="pilotRow">{['D','C'].includes(r.grade)&&<button className="btn primary" onClick={()=>run(path,{action:r.grade==='D'?'confirm':'check'})}>{r.grade==='D'?'Confirm match':'Verify'}</button>}
 {r.grade!=='D'&&<form onSubmit={e=>{e.preventDefault();run(path,{action:'correct',value:Number(new FormData(e.currentTarget).get('value'))})}}><input name="value" aria-label="Replacement" type="number" min="0" max="10000" required step="any"/><button className="btn outline-btn">Correct</button></form>}
 <button className="btn outline-btn" onClick={()=>{if(window.confirm('Reject this value and notify prior recipients?'))run(path,{action:'reject'})}}>Reject</button></div></td></tr>})}
 </tbody></table></div></>}
 {role==='Provider'&&<><h3>Consenting patients</h3>{!board.patients?.length&&<p>No active lab permissions.</p>}{board.patients?.map(patient=><button key={patient} className="btn primary" onClick={()=>run('package',{purpose:'care',patient})}>Open results · {patient}</button>)}</>}
 {role==='Researcher'&&<><h3>Study LAB-01</h3><p>Only approved, verified results are eligible. Subject codes are study-specific and dates are shifted.</p><button className="btn primary" onClick={()=>run('package',{purpose:'study'})}>Request study package</button></>}
 {release&&<><h3>Package {release.package}</h3><p>{release.manifest.included} included {Object.entries(release.manifest.excluded).map(([k,v])=>' · '+k+' ('+v+')')}</p>
 <div className="scroll"><table><thead><tr><th>Report or subject</th><th>Date</th><th>Test</th><th>Grade</th><th>Result</th></tr></thead><tbody>
 {release.values.map((r,i)=><tr key={i}><td>{r.subject??r.report}<br/>{r.source}</td><td>{r.date}</td><td>{r.field}</td><td>{r.grade}</td><td>{r.warning?<details className="labWarning"><summary>{r.warning}</summary>Report entry · {r.original_entry} {r.unit}</details>:r.value+' '+r.unit}</td></tr>)}
 </tbody></table></div>
 {release.purpose==='study'&&<a className="btn primary" download={'LAB-01-'+release.package+'.csv'} href={'data:text/csv;charset=utf-8,'+encodeURIComponent(['subject,date,test,value,unit,grade',...release.values.map(v=>[v.subject,v.date,v.field,v.value,v.unit,v.grade].join(','))].join('\n'))}>Download CSV</a>}</>}
 </fieldset>}</section>
}
