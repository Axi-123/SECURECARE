import {useEffect,useState,type FormEvent} from 'react'
import {createRoot} from 'react-dom/client'
import {Fingerprint,LockKeyhole} from 'lucide-react'
import '@fontsource-variable/inter'
import './styles.css'
import {PublicPage,AuthAside} from './public'
import {Portal} from './portal'
import {api,ApiError,type Person} from './api'
import {Button} from './components/ui/button'
function go(path:string,replace=false){if(replace)history.replaceState(null,'',path);else history.pushState(null,'',path);window.dispatchEvent(new PopStateEvent('popstate'))}
function App(){
 const [path,setPath]=useState(location.pathname),[user,setUser]=useState<Person|null>(null),[checked,setChecked]=useState(''),[err,error]=useState(''),[retry,again]=useState(0),[message,msg]=useState(''),[next,setNext]=useState('')
 const protectedPage=path.startsWith('/app/')||path.startsWith('/record/')
 const scope=protectedPage?'workspace':path==='/signin'?'signin':'public'
 const ready=scope==='public'||checked===scope
 useEffect(()=>{function route(){setPath(location.pathname);window.scrollTo(0,0)}function intercept(e:MouseEvent){const a=(e.target as Element)?.closest?.('a');if(!a||e.defaultPrevented||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||a.target||a.hasAttribute('download')||a.origin!==location.origin||a.pathname==='/docs')return;e.preventDefault();go(a.pathname+a.search)}function expired(){setUser(null);msg('Your session ended. Sign in to continue.');go('/signin',true)}window.addEventListener('popstate',route);document.addEventListener('click',intercept);window.addEventListener('session-ended',expired);return()=>{window.removeEventListener('popstate',route);document.removeEventListener('click',intercept);window.removeEventListener('session-ended',expired)}},[])
 useEffect(()=>{let live=true;if(scope==='public'){setChecked('public');return}setChecked('');error('');api<Person>('/auth/me').then(p=>{if(live)setUser(p)}).catch(e=>{if(!live)return;if(e instanceof ApiError&&e.status===401)setUser(null);else error('Unable to reach the API.')}).finally(()=>{if(live)setChecked(scope)});return()=>{live=false}},[scope,retry])
 useEffect(()=>{if(err||!ready)return;if(protectedPage&&!user){if(path.startsWith('/record/'))setNext(path);go('/signin',true)}else if(user&&path==='/signin')go('/app/'+user.role.toLowerCase()+'/overview',true);else if(protectedPage&&user&&path.startsWith('/app/')&&path.split('/')[2]!==user.role.toLowerCase())go('/app/'+user.role.toLowerCase()+'/overview',true)},[ready,user,path,err])
 useEffect(()=>{const section=path.split('/').filter(Boolean).pop()||'Home';document.title=(section.charAt(0).toUpperCase()+section.slice(1))+' | SecureCare'},[path])
 if((protectedPage||path==='/signin')&&err)return <main className="standby"><p role="alert">{err}</p><Button onClick={()=>again(i=>i+1)}>Retry connection</Button></main>
 if((protectedPage||path==='/signin')&&!ready)return <main role="status" className="standby">Checking session…</main>
 if(path==='/signin'||path==='/mfa')return <Auth key={path} mfa={path==='/mfa'} notice={message} onPassword={()=>{msg('');go('/mfa')}} onVerified={p=>{setUser(p);msg('');go(next||'/app/'+p.role.toLowerCase()+'/overview',true);setNext('')}}/>
 if(protectedPage){if(!user)return <main className="standby">Checking access…</main>;return <Portal user={user} slug={path.startsWith('/record/')?'records':path.split('/')[3]||'overview'} shared={path.startsWith('/record/')?decodeURIComponent(path.slice(8)):undefined} signout={async()=>{await api('/auth/logout','POST');setUser(null);setNext('');go('/signin',true)}}/>}
 return <PublicPage key={path} page={path==='/'?'home':path.slice(1)}/>
}
function Auth({mfa,notice,onPassword,onVerified}:{mfa:boolean;notice:string;onPassword:()=>void;onVerified:(p:Person)=>void}){
 const [busy,working]=useState(false),[error,setError]=useState('')
 async function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();working(true);setError('');const v=Object.fromEntries(new FormData(e.currentTarget));try{if(mfa)onVerified(await api<Person>('/auth/mfa','POST',v));else{await api('/auth/login','POST',v);onPassword()}}catch(e){setError((e as Error).message+(mfa?' · Start a new sign-in to retry.':''))}finally{working(false)}}
 return <div className="auth-page"><AuthAside/><main className="auth-form"><a className="textlink" href="/">SecureCare home</a><form onSubmit={submit}>{mfa?<Fingerprint size={31}/>:<LockKeyhole size={28}/>}<h1>{mfa?'Verify your identity':'Sign in'}</h1><p>{mfa?'Enter the current six-digit code from your authenticator.':'Use your SecureCare account to open your workspace.'}</p>{notice&&<p role="status">{notice}</p>}{mfa?<label className="field">Authentication code<input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" required autoFocus/></label>:<><label className="field">Username<input name="username" maxLength={128} autoComplete="username" required autoFocus/></label><label className="field">Password<input name="password" maxLength={1024} type="password" autoComplete="current-password" required/></label></>}{error&&<p role="alert" className="error">{error}</p>}<Button disabled={busy} type="submit">{busy?'Verifying…':mfa?'Verify and sign in':'Continue'}</Button>{mfa&&<a href="/signin" className="textlink">Start a new sign-in</a>}</form></main></div>
}
createRoot(document.getElementById('root')!).render(<App/>)
