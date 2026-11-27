import { defineConfig } from 'vite'
export default defineConfig({esbuild:{jsx:'automatic'},server:{host:'localhost',proxy:{'/api':{target:'https://localhost:8000',secure:false}}}})
