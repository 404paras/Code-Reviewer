import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { api, type MeResponse, type Repo, type Event } from '../api'

function EventCard({ event }: { event: Event }) {
  const pr = event.payload.pull_request as Record<string, unknown>
  const user = (pr.user as Record<string, unknown>)?.login ?? 'Unknown'
  const head = (pr.head as Record<string, unknown>)?.ref ?? '?'
  const base = (pr.base as Record<string, unknown>)?.ref ?? '?'
  const sha  = (pr.head as Record<string, unknown>)?.sha ?? '?'
  const draft = pr.draft ? 'Yes' : 'No'
  const body = pr.body as string | undefined

  return (
    <article className="card">
      <div className="card-row">
        <p><strong>#{event.pr_number}</strong> <code>pull_request.{event.action}</code></p>
        <span className="muted" style={{ fontSize: '0.8rem' }}>{event.received_at?.slice(0, 19).replace('T', ' ')} UTC</span>
      </div>
      <h2><a href={event.pr_url} rel="noreferrer">{pr.title as string}</a></h2>
      <dl className="event-dl">
        <dt>Author</dt><dd>{user as string}</dd>
        <dt>Branches</dt><dd>{String(head)} → {String(base)}</dd>
        <dt>Head commit</dt><dd><code>{(sha as string).slice(0, 12)}</code></dd>
        <dt>Draft</dt><dd>{draft}</dd>
        <dt>Delivery ID</dt><dd><code style={{ fontSize: '0.75rem' }}>{event.delivery}</code></dd>
      </dl>
      {body && (
        <details>
          <summary>PR description</summary>
          <pre>{body}</pre>
        </details>
      )}
      <details>
        <summary>Full webhook JSON</summary>
        <pre>{JSON.stringify(event.payload, null, 2)}</pre>
      </details>
    </article>
  )
}

function isMergedOrClosed(event: Event): boolean {
  const pr = event.payload.pull_request as Record<string, unknown>
  return pr.merged === true || pr.state === 'closed'
}

export default function RepoDetail({ me }: { me: MeResponse }) {
  const { id } = useParams<{ id: string }>()
  const [data, setData] = useState<{ repo: Repo; events: Event[] } | null | 'loading'>('loading')

  useEffect(() => {
    if (!id) return
    api.events(Number(id))
      .then(setData)
      .catch(() => setData(null))
  }, [id])

  const openEvents = data && data !== 'loading'
    ? data.events.filter(e => !isMergedOrClosed(e))
    : []

  return (
    <>
      <nav className="navbar">
        <span className="navbar-brand">Code Reviewer</span>
        <div className="navbar-right">
          <span className="muted" style={{ fontSize: 13 }}>Signed in as <strong>{me.user.login}</strong></span>
        </div>
      </nav>
      <main className="container">
        {data === 'loading' ? (
          <p className="muted">Loading…</p>
        ) : !data ? (
          <article className="card empty-state">
            <h2>Repository not found</h2>
            <p>It may have been removed or you may not have access.</p>
            <Link to="/" className="btn-primary">Back to dashboard</Link>
          </article>
        ) : (
          <>
            <div className="page-header">
              <h1>{data.repo.full_name}</h1>
              <span className={`badge badge-${data.repo.sync_status}`}>sync: {data.repo.sync_status}</span>
            </div>
            <p className="muted subtitle">
              <Link to="/">← All repositories</Link>
            </p>

            {openEvents.length === 0 ? (
              <article className="card empty-state">
                <h2>No open pull request events</h2>
                <p>Merged and closed PRs are hidden. Open a pull request to see it here.</p>
              </article>
            ) : (
              openEvents.map(e => <EventCard key={e.delivery} event={e} />)
            )}
          </>
        )}
      </main>
    </>
  )
}
