import * as SwitchPrimitive from '@radix-ui/react-switch'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * The track is the control edge color when off and ink when on; the thumb is the page color in
 * both, flat like everything else on the page. The on state also moves the thumb, so it never
 * rests on color alone.
 */
export function Switch({ className, ...props }: ComponentProps<typeof SwitchPrimitive.Root>) {
  return (
    <SwitchPrimitive.Root
      className={cn(
        'peer inline-flex h-6 w-10 shrink-0 items-center rounded-full border border-transparent bg-input transition-colors duration-200 disabled:cursor-not-allowed disabled:opacity-40 data-[state=checked]:bg-accent',
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb className="pointer-events-none block size-5 translate-x-px rounded-full bg-on-accent transition-transform duration-200 ease-standard data-[state=checked]:translate-x-[1.0625rem]" />
    </SwitchPrimitive.Root>
  )
}
