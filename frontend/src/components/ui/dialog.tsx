import * as Dialog from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'
export function Modal({title,children,onClose,busy=false}:{title:string,children:ReactNode,onClose:()=>void,busy?:boolean}){
return <Dialog.Root open onOpenChange={open=>{if(!open&&!busy)onClose()}}><Dialog.Portal><Dialog.Overlay className="overlay"/><Dialog.Content aria-describedby={undefined} className="modal"><header><Dialog.Title>{title}</Dialog.Title><Dialog.Close disabled={busy} className="icon" aria-label="Close dialog"><X size={18}/></Dialog.Close></header>{children}</Dialog.Content></Dialog.Portal></Dialog.Root>
}
