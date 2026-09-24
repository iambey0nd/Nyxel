import { type InputHTMLAttributes, type ReactNode, type TextareaHTMLAttributes, forwardRef } from 'react'
import { cn } from '../../lib/utils'

interface FieldWrapProps {
  label?: string
  hint?: string
  required?: boolean
}

function FieldLabel({ label, hint, required }: FieldWrapProps) {
  if (!label) return null
  return (
    <div className="mb-1.5 flex items-baseline justify-between">
      <label className="text-sm font-medium text-text">
        {label}
        {required && <span className="ml-0.5 text-accent">*</span>}
      </label>
      {hint && <span className="text-xs text-text-muted">{hint}</span>}
    </div>
  )
}

interface InputProps extends InputHTMLAttributes<HTMLInputElement>, FieldWrapProps {
  icon?: ReactNode
  /** Layout classes (width, flex-1, col-span, ...) for the field's own
   * wrapper div — this is what `className` on a plain <input> would do in a
   * flex/grid parent, since the wrapper (not the <input>) is the actual flex/grid item. */
  className?: string
  /** Style overrides for the <input> element itself (height, text size, ...). */
  inputClassName?: string
}

export const Input = forwardRef<HTMLInputElement, InputProps>(
  ({ label, hint, required, icon, className, inputClassName, ...props }, ref) => (
    <div className={className}>
      <FieldLabel label={label} hint={hint} required={required} />
      <div className="relative">
        {icon && (
          <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-text-muted">
            {icon}
          </span>
        )}
        <input
          ref={ref}
          className={cn(
            'h-10 w-full rounded-lg border border-border bg-surface px-3 text-sm text-text placeholder:text-text-muted',
            'transition-colors focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20',
            icon && 'pl-9',
            inputClassName
          )}
          {...props}
        />
      </div>
    </div>
  )
)
Input.displayName = 'Input'

interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement>, FieldWrapProps {
  className?: string
  inputClassName?: string
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(
  ({ label, hint, required, className, inputClassName, ...props }, ref) => (
    <div className={className}>
      <FieldLabel label={label} hint={hint} required={required} />
      <textarea
        ref={ref}
        className={cn(
          'w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text placeholder:text-text-muted',
          'transition-colors focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20',
          inputClassName
        )}
        {...props}
      />
    </div>
  )
)
Textarea.displayName = 'Textarea'

interface SelectProps extends InputHTMLAttributes<HTMLSelectElement>, FieldWrapProps {
  options: { label: string; value: string }[]
  className?: string
  inputClassName?: string
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(
  ({ label, hint, required, options, className, inputClassName, ...props }, ref) => (
    <div className={className}>
      <FieldLabel label={label} hint={hint} required={required} />
      <select
        ref={ref as any}
        className={cn(
          'h-10 w-full rounded-lg border border-border bg-surface px-3 text-sm text-text',
          'transition-colors focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20',
          inputClassName
        )}
        {...(props as any)}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  )
)
Select.displayName = 'Select'
