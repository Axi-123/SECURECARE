import {createRoot} from 'react-dom/client'
import '@fontsource-variable/inter'
import './styles.css'
import {PublicPage} from './public'

const page=location.pathname.slice(import.meta.env.BASE_URL.length).split('/')[0]
createRoot(document.getElementById('root')!).render(<PublicPage page={page || 'home'}/>)
