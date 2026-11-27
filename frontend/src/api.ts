export type Role='Patient'|'Provider'|'Researcher'|'Administrator'
export type Person={role:Role;username:string;full_name:string}
export type Value=string|number|boolean|null|Value[]|{[key:string]:Value}
export type Row={[key:string]:Value}
export class ApiError extends Error{constructor(public status:number,message:string){super(message)}}
export async function api<T>(path:string,method='GET',body?:unknown):Promise<T>{
 const res=await fetch('/api/v1'+path,{method,credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-SecureCare-Request':'1'},body:body===undefined?undefined:JSON.stringify(body)})
 if(!res.ok){const data=await res.json().catch(()=>({}));if(res.status===401&&!path.startsWith('/auth/'))window.dispatchEvent(new Event('session-ended'));throw new ApiError(res.status,data.error||'Service unavailable')}
 return res.json()
}
export function title(s:string){return s.toLowerCase().replace(/_/g,' ').replace(/^./,c=>c.toUpperCase())}
export function display(key:string,val:Value|undefined):string{
 if(val==null||val==='')return '—'
 if(typeof val==='boolean')return val?'Yes':'No'
 const s=String(val)
 if(/(_id|username|subject_pseudonym|created_by|attending_physician|ssn|phone|address|dob|email|source_ip)$/.test(key))return s.length<=4?'••••':'•••• '+s.slice(-4)
 if(key.endsWith('_hash'))return s.slice(0,8)+'…'+s.slice(-6)
 if(/^(timestamp|created_at|expires_at)$/.test(key)){const d=new Date(/Z$|[+-]\d\d:\d\d$/.test(s)?s:s.replace(' ','T')+'Z');return Number.isNaN(+d)?'—':d.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})}
 if(['status','action','severity','outcome'].includes(key))return title(s)
 return s
}
