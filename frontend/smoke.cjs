// Runs against an isolated, synthetic instance started by scripts/browser_smoke.py.
const { chromium } = require(process.env.SECURECARE_PLAYWRIGHT || 'playwright')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

async function main(){
 const origin=process.env.SECURECARE_SMOKE_ORIGIN
 assert(origin && new URL(origin).hostname==='127.0.0.1','Use scripts/browser_smoke.py')
 const browser=await chromium.launch({channel:'msedge',headless:true})
 const shots=path.join(__dirname,'.cache','smoke')
 fs.mkdirSync(shots,{recursive:true})
 try {
  const ctx=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:900}})
  const page=await ctx.newPage()
  const errors=[]
  assert.equal((await ctx.request.get(origin+'/assets/securecare-v2.png')).status(),200)
  page.on('pageerror',e=>errors.push(e.message))
  for(const slug of ['','features','architecture','documentation','about']){
   await page.goto(origin+'/'+slug)
   await page.getByRole('heading',{level:1}).waitFor()
   if(!slug) await page.screenshot({path:path.join(shots,'home.png'),fullPage:true})
  }
  await page.goto(origin+'/architecture')
  await page.getByRole('button',{name:'Replication'}).click()
  await page.getByRole('heading',{name:'Read from a healthy node'}).waitFor()
  const identities=JSON.parse(await new Promise(resolve=>{
   let s='';process.stdin.setEncoding('utf8');process.stdin.on('data',x=>s+=x);process.stdin.on('end',()=>resolve(s))
  }))
  for(const role of ['Patient','Provider','Researcher','Administrator']){
   const account=identities[role]
   await page.goto(origin+'/signin')
   await page.getByLabel('Username',{exact:true}).fill(account.username)
   await page.getByLabel('Password',{exact:true}).fill(account.password)
   await page.getByRole('button',{name:'Continue'}).click()
   await page.getByLabel('Authentication code').fill(totp(account.key))
   await page.getByRole('button',{name:'Verify and sign in'}).click()
   await page.waitForURL('**/overview')
   const navigation=page.getByRole('navigation',{name:'Workspace pages'})
   const links=await navigation.getByRole('link').evaluateAll(els=>els.map(e=>e.href))
   assert(links.length>=4)
   for(const url of links){
    await page.goto(url)
    if(url.endsWith('/pilot')){
     const lab=page.locator('.labPilot')
     await lab.locator('fieldset:enabled').waitFor()
     if(role==='Patient'){
      for(const grant of await lab.getByRole('button',{name:'Grant',exact:true}).all()){
       await grant.click()
       await lab.locator('fieldset:enabled').waitFor()
      }
     }
     if(role==='Provider'){
      await lab.getByRole('button',{name:/Open results/}).first().click()
      await lab.locator('summary').first().waitFor()
     }
     if(role==='Administrator'){
      await lab.getByLabel('Investigator').selectOption({index:1})
      await lab.getByLabel('Basis').selectOption('consent')
      await lab.getByLabel('First excluded date').fill('2099-01-01')
      await lab.getByLabel('Ethics approved').check()
      await lab.getByLabel('Hospital approved').check()
      await lab.getByText('Save decision').click()
      await lab.getByText('Study decision recorded').waitFor()
      await lab.locator('fieldset:enabled').waitFor()
      assert(await lab.getByLabel('Ethics approved').isChecked())
     }
    }
    await page.locator('.content .panel,.content .metrics').first().waitFor()
    await page.getByText('Loading workspace…',{exact:true}).waitFor({state:'hidden'})
    assert.equal(await page.getByRole('alert').count(),0)
   }
   await page.goto(links[0])
   await page.locator('.metrics').waitFor()
   await page.screenshot({path:path.join(shots,role+'.png'),fullPage:true})
   if(role==='Patient'){
    await navigation.getByRole('link',{name:'Health records'}).click()
    await page.getByRole('button',{name:'View record'}).first().click()
    await page.getByRole('heading',{name:'Clinical findings'}).waitFor()
    await page.getByRole('button',{name:'Close dialog'}).click()
   }
   if(role==='Patient'){
    await navigation.getByRole('link',{name:'Overview'}).click()
    await page.getByRole('heading',{name:'Health timeline'}).waitFor()
    await page.locator('.timeline-link').first().click()
    await page.locator('.finding').first().waitFor()
    await page.getByRole('button',{name:'Close dialog'}).click()
    await navigation.getByRole('link',{name:'Consent management'}).click()
    await page.getByRole('button',{name:'Grant consent'}).click()
    const dialog=page.getByRole('dialog')
    await dialog.getByLabel('Provider',{exact:true}).selectOption({index:1})
    await dialog.getByLabel('Record scope').selectOption('Neurology')
    await dialog.getByRole('button',{name:'Grant consent'}).click()
    const directive=page.getByRole('row').filter({hasText:'Neurology'})
    await directive.getByRole('button',{name:'Revoke'}).click()
    await page.getByRole('dialog').getByRole('button',{name:'Revoke consent'}).click()
    await directive.getByText('Revoked',{exact:true}).waitFor()
   }
   if(role==='Provider'){
    await navigation.getByRole('link',{name:'Patient search'}).click()
    await page.getByRole('button',{name:'View profile'}).first().click()
    await page.getByText('Recorded diagnoses',{exact:true}).waitFor()
    await page.getByRole('button',{name:'Add encounter'}).click()
    const dialog=page.getByRole('dialog')
    assert(await dialog.getByLabel('Patient identifier').inputValue())
    await dialog.getByLabel('Encounter title').fill('Synthetic follow-up')
    await dialog.getByLabel('Specialty').selectOption('Neurology')
    await dialog.getByLabel('Diagnosis').fill('Synthetic observation')
    await dialog.getByLabel('Clinical notes').fill('For workflow testing.')
    await dialog.getByLabel('Care plan (optional)',{exact:true}).fill('Synthetic follow-up visit.')
    await dialog.getByRole('button',{name:'Create record'}).click()
    await navigation.getByRole('link',{name:'Secure sharing'}).click()
    await page.getByRole('row').filter({hasText:'Synthetic follow-up'}).getByRole('button',{name:'Copy link'}).click()
    await ctx.grantPermissions(['clipboard-read','clipboard-write'],{origin})
    await page.getByRole('dialog').getByRole('button',{name:'Copy authorized link'}).click()
    await page.getByText('Record link copied.').waitFor()
    const href=await page.evaluate(()=>navigator.clipboard.readText())
    assert(href.startsWith(origin+'/record/'))
    await page.goto(href)
    await page.getByRole('heading',{name:'Treatment and follow-up'}).waitFor()
    await page.getByRole('button',{name:'Close dialog'}).click()
   }
   if(role==='Researcher'){
    await page.getByLabel('Specialty',{exact:true}).selectOption('Cardiology')
    await page.getByLabel('Group distribution by').selectOption('age_group')
    const downloadPromise=page.waitForEvent('download')
    await page.getByRole('button',{name:'Export selection'}).click()
    const file=await downloadPromise
    const subset=JSON.parse(fs.readFileSync(await file.path(),'utf8'))
    assert(subset.length && subset.every(r=>r.record_type==='Cardiology' && !('patient_id' in r)))
   }
   if(role==='Administrator'){
    await page.getByRole('heading',{name:'Incident timeline'}).waitFor()
    await page.getByLabel('Severity',{exact:true}).selectOption({index:1})
    await navigation.getByRole('link',{name:'Simulated infrastructure'}).click()
    await page.getByRole('button',{name:/Azure Blob/}).click()
    assert.equal(await page.getByRole('button',{name:/Azure Blob/}).getAttribute('aria-pressed'),'true')
    await page.getByRole('row').filter({hasText:'Azure Blob'}).getByRole('button',{name:'Set state'}).click()
    await page.getByLabel('Node state').selectOption('DEGRADED')
    await page.getByRole('button',{name:'Update simulated node'}).click()
    await page.getByRole('row').filter({hasText:'Azure Blob'}).getByText('Degraded',{exact:true}).waitFor()
    await navigation.getByRole('link',{name:'Compliance'}).click()
    await page.getByRole('heading',{name:'Technical control evidence'}).waitFor()
    await page.getByText(/contain all four envelope fields/).first().waitFor()
   }
   await page.setViewportSize({width:390,height:844})
   await page.getByRole('button',{name:'Open navigation'}).click()
   await navigation.getByRole('link',{name:'Overview'}).click()
   await page.locator('.metrics').waitFor()
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Mobile portal overflow: '+role)
   await page.setViewportSize({width:1440,height:900})
   await page.locator('.profile').click()
   await page.getByRole('button',{name:'Sign out'}).click()
   await page.waitForURL('**/signin')
  }
  for(const width of [390,768]){
   await page.setViewportSize({width,height:844});await page.goto(origin)
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
   await page.screenshot({path:path.join(shots,'home-'+width+'.png'),fullPage:true})
  }
  assert.deepEqual(errors,[])
  console.log('Public pages, architecture, four MFA journeys, portal routes, clinical dialog and responsive home passed.')
 } finally {await browser.close()}
}

function totp(base32){
 const crypto=require('node:crypto')
 const bits=[...base32].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('')
 const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)))
 const t=Buffer.alloc(8);t.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)))
 const h=crypto.createHmac('sha1',key).update(t).digest(),offset=h[19]&15
 return String((h.readUInt32BE(offset)&0x7fffffff)%1000000).padStart(6,'0')
}
main().catch(e=>{console.error(e.message);process.exitCode=1})
