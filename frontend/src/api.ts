// Thin fetch wrapper. All requests are same-origin so cookies work automatically.

export interface User { login: string }
export interface MeResponse { user: User; csrf: string; install_url: string | null }
export interface Repo {
  repo_id: number
  full_name: string
  account_login: string
  sync_status: string
  sync_detail: string | null
}
export interface Event {
  pr_number: number
  action: string
  pr_url: string
  received_at: string
  delivery: string
  payload: { pull_request: Record<string, unknown> }
}

async function req<T>(method: string, path: string, csrf?: string): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (csrf) headers['X-CSRF-Token'] = csrf
  const res = await fetch(path, { method, headers, credentials: 'same-origin' })
  if (res.status === 204) return undefined as T
  if (!res.ok) throw new Error(String(res.status))
  return res.json()
}

export const api = {
  me: () => req<MeResponse>('GET', '/api/me'),
  repos: () => req<{ repos: Repo[] }>('GET', '/api/repos'),
  events: (id: number) => req<{ repo: Repo; events: Event[] }>('GET', `/api/repos/${id}/events`),
  removeRepo: (id: number, csrf: string) => req<void>('DELETE', `/api/repos/${id}`, csrf),
  logout: (csrf: string) => req<void>('POST', '/api/logout', csrf),
}
