// Read a private invitation from stdin. Never log the URL or session values.
const {chromium}=require(process.env.SECURECARE_PLAYWRIGHT||'playwright')
const assert=require('node:assert/strict')
const url=new URL(require('node:fs').readFileSync(0,'utf8').trim())
const origin=url.origin
const headers={'X-SecureCare-Request':'1'}
async function test(){
 const browser=await chromium.launch({channel:'msedge',headless:true})
 try{
 const page=await browser.newPage()
 page.setDefaultTimeout(20000)
 const post=(path,data)=>page.request.post(origin+path,{data,headers})
 const get=path=>page.request.get(origin+path)
 assert.equal((await post('/classroom/role',{role:'Patient'})).status(),401)
 assert.equal((await post('/classroom/invite',{token:'invalid'})).status(),403)
 assert.equal((await get('/api/v1/auth/me')).status(),401)
 console.log('Unauthenticated and invalid requests blocked')
 await page.goto(url.href)
 await page.getByText('Choose a portal').waitFor()
 assert.equal(page.url(),origin+'/')
 assert.equal((await get('/api/v1/auth/me')).status(),401)
 assert.equal((await post('/classroom/role',{role:'Unknown'})).status(),422)
 let prior
 for(const role of ['Patient','Provider','Researcher','Administrator']){
   await page.getByRole('button',{name:new RegExp('^'+role)}).click()
   const inside=page.frameLocator('iframe')
   await inside.locator('.metrics').first().waitFor()
   const identity=await (await get('/api/v1/auth/me')).json()
   assert.equal(identity.role,role)
   const session=(await page.context().cookies()).find(c=>c.name==='__Host-securecare')
   assert(session.secure&&session.httpOnly&&session.sameSite==='Strict')
   if(prior){
     assert(session.value!==prior.value)
     const rejected=await browser.newContext()
     await rejected.addCookies([prior])
     assert.equal((await rejected.request.get(origin+'/api/v1/auth/me')).status(),401)
     await rejected.close()
   }
   prior=session
   await inside.getByRole('link',{name:'Lab pilot'}).click()
   await inside.locator('.labPilot fieldset:enabled').waitFor()
   console.log(role,'dashboard and lab pilot verified')
   await page.getByRole('button',{name:'Switch role'}).click()
 }
 await page.getByRole('button',{name:'End demo'}).click()
 await page.getByText('Private invitation required').waitFor()
 assert.equal((await get('/api/v1/auth/me')).status(),401)
 assert.equal((await post('/classroom/role',{role:'Administrator'})).status(),401)
 await page.setViewportSize({width:390,height:844})
 await page.goto(url.href)
 await page.getByText('Choose a portal').waitFor()
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
 await page.getByRole('button',{name:/^Patient/}).click()
 await page.frameLocator('iframe').locator('.metrics').first().waitFor()
 await page.getByRole('button',{name:'End demo'}).click()
 await page.getByText('Private invitation required').waitFor()
 console.log('Role rotation, session revocation, mobile and link reuse verified')
 }finally{await browser.close()}
}
test().catch(e=>{console.error(e.name,e.stack.split('\n').filter(l=>l.includes('class-smoke.cjs')).pop(),e.message.split('\n')[0].replace(/#.*/,'').slice(0,70));process.exitCode=1})
