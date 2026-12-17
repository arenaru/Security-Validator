/** "1 target", "3 targets". Every word passed here takes a plain "s" plural. */
export function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? '' : 's'}`
}
