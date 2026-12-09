export type Unread = { count: number; peer: string | null }

declare module 'claude-code' {
  interface PluginState {
    'pg-context-bridge': { unread: Unread }
  }
}
