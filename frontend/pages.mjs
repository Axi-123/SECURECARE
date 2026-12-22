// Build only the public site for the project URL on GitHub Pages.
import {build} from 'vite'
import {copyFile, mkdir, writeFile, cp} from 'node:fs/promises'

await build({
  mode: 'pages',
  base: '/SECURECARE/',
  configFile: false,
  esbuild: {jsx: 'automatic'},
  build: {outDir: 'dist/pages', emptyOutDir: true},
  plugins: [{
    name: 'public-entry',
    transformIndexHtml: {order: 'pre', handler: html => html.replace('/src/main.tsx','/src/pages.tsx')}
  }]
})
for (const route of ['architecture','documentation','about','features']) {
  await mkdir('dist/pages/'+route, {recursive:true})
  await copyFile('dist/pages/index.html','dist/pages/'+route+'/index.html')
}
await writeFile('dist/pages/.nojekyll','')

await cp('../docs/demo', 'dist/pages/demo', {recursive:true})
