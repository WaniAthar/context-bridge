import { atom, read, update } from 'claude-code'
import type { Register } from 'claude-code'

import type { Unread } from '../types'

// Polls the pg-context-bridge server's list_peers (which reports the unread count without
// consuming messages) and shows a band above the prompt while messages wait. The plugin's
// UserPromptSubmit hook delivers them on the next prompt, which clears the band.
const SERVER = 'plugin:pg-context-bridge:pair'
const POLL_MS = 3000

const unread = atom({ plugin: 'pg-context-bridge', key: 'unread' } as const, { count: 0, peer: null } as Unread)

export const register: Register = on => {
  let poll: { cancel: () => void } | null = null

  on('session.start', async ($, e, next) => {
    poll?.cancel()
    poll = $.clock.every(POLL_MS, async () => {
      let now: Unread = { count: 0, peer: null }
      try {
        const res = await $.mcp.call(SERVER, 'list_peers')
        const text = res.content.map(b => ('text' in b ? b.text : '')).join('\n')
        const count = res.isError ? 0 : Number(/Unread messages: (\d+)/.exec(text)?.[1] ?? 0)
        const peer = /"name": "([\w.-]+)"/.exec(text)?.[1] ?? null
        now = { count, peer }
      } catch {
        // server not connected yet, or not paired: show nothing
      }
      const before = await read($, unread)
      if (now.count === before.count && now.peer === before.peer) return
      if (now.count > before.count) {
        $.ui.toast(`New message from ${now.peer ?? 'your paired Claude'}. Send any prompt to read it.`, { place: 'bar', key: 'pg-context-bridge-unread' })
      }
      await update($, unread, () => now)
    })
    return next(e)
  })

  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    const { count, peer } = await read($, unread)
    if (count === 0 || e.props.hasSurvey) return next(e)
    const { Box, Text } = $.ui.resolve(e)
    return (
      <Box>
        <Text color="cyan">✉ {count} unread {count === 1 ? 'message' : 'messages'} from {peer ?? 'your paired Claude'}</Text>
        <Text dimColor> · send any prompt to read</Text>
      </Box>
    )
  })
}
