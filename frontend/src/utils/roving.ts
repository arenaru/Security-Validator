import type { KeyboardEvent } from 'react'

const NEXT_KEYS = new Set(['ArrowRight', 'ArrowDown'])
const PREV_KEYS = new Set(['ArrowLeft', 'ArrowUp'])

/**
 * Arrow / Home / End movement for a tablist or radiogroup (roving tabindex):
 * the group is one Tab stop and arrows move between its items. Selection
 * follows focus, as both patterns expect.
 */
export function rovingKeyDown<T>(
  event: KeyboardEvent<HTMLElement>,
  items: readonly T[],
  current: number,
  select: (item: T) => void,
) {
  if (!items.length) return
  let next: number
  if (NEXT_KEYS.has(event.key)) next = (current + 1) % items.length
  else if (PREV_KEYS.has(event.key)) next = (current - 1 + items.length) % items.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = items.length - 1
  else return

  event.preventDefault()
  select(items[next])
  const group = event.currentTarget.closest('[role="tablist"], [role="radiogroup"]')
  const buttons = group?.querySelectorAll<HTMLElement>('[role="tab"], [role="radio"]')
  buttons?.[next]?.focus()
}
