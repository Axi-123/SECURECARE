import type { ButtonHTMLAttributes } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '../../utils'
const variants=cva('btn inline-flex items-center justify-center gap-2 focus-visible:outline-2 disabled:opacity-50',{variants:{variant:{default:'primary',outline:'outline-btn',ghost:'ghost'}},defaultVariants:{variant:'default'}})
export function Button({variant,className,type='button',...props}:ButtonHTMLAttributes<HTMLButtonElement>&VariantProps<typeof variants>){return <button type={type} className={cn(variants({variant}),className)} {...props}/>}
