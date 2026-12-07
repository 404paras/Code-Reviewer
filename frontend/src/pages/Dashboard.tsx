import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type MeResponse, type Repo } from '../api'

const BADGE_COLOR: Record<string, string> = {
  pending: 'badge badge-pending',
  syncing: 'badge badge-syncing',
  ready:   'badge badge-ready',
  failed:  'badge badge-failed',
}

function RepoCard({ repo, csrf, onRemove }: { repo: Repo; csrf: string; onRemove: (id: number) => void }) {
  const [removing, setRemoving] = useState(false)

  async function handleRemove() {
    if (!confirm(`Remove ${repo.full_name} and delete its stored PR events?`)) return
    setRemoving(true)
    await api.removeRepo(repo.repo_id, csrf)
    onRemove(repo.repo_id)
  }

  return (
    <article className="card">
      <div className="card-row">
        <h2><Link to={`/repos/${repo.repo_id}`}>{repo.full_name}</Link></h2>
        <span className={BADGE_COLOR[repo.sync_status] ?? 'badge'}>
          sync: {repo.sync_status}
        </span>
      </div>
      <p className="muted">Owner: {repo.account_login}{repo.sync_detail ? ` · ${repo.sync_detail}` : ''}</p>
      <button className="btn-danger" onClick={handleRemove} disabled={removing}>
        {removing ? 'Removing…' : 'Remove from dashboard'}
      </button>
    </article>
  )
}

function SkeletonCard() {
  return <article className="card skeleton"><div /><div /><div /></article>
}

export default function Dashboard({ me, onMeChange }: { me: MeResponse; onMeChange: (v: MeResponse | null) => void }) {
  const [repos, setRepos] = useState<Repo[] | null>(null)

  useEffect(() => {
    api.repos().then(r => setRepos(r.repos)).catch(() => setRepos([]))
  }, [])

  async function handleLogout() {
    await api.logout(me.csrf)
    onMeChange(null)
    window.location.href = '/auth/github'
  }

  return (
    <>
      <nav className="navbar">
        <span className="navbar-brand">Code Reviewer</span>
        <div className="navbar-right">
          <span className="muted">Signed in as <strong>{me.user.login}</strong></span>
          <button className="btn-ghost" onClick={handleLogout}>Sign out</button>
        </div>
      </nav>

      <main className="container">
        <div className="page-header">
          <h1>Your repositories</h1>
          {me.install_url && (
            <a className="btn-primary" href={me.install_url} rel="noreferrer">
              Connect a repository
            </a>
          )}
        </div>
        <p className="muted subtitle">
          Repositories where this app is installed and your account has access.
          Access is verified with GitHub on each load.
        </p>

        {repos === null ? (
          // Loading skeletons — shown immediately while GitHub access check runs
          <>{[0,1,2].map(i => <SkeletonCard key={i} />)}</>
        ) : repos.length === 0 ? (
          <article className="card empty-state">
            <h2>No connected repositories yet</h2>
            <p>Install the GitHub App on a repository. Once installed it will appear here.</p>
            {me.install_url && (
              <a className="btn-primary" href={me.install_url} rel="noreferrer">
                Connect a repository
              </a>
            )}
            <p className="muted">For private repositories, both your account and this app must have access.</p>
          </article>
        ) : (
          repos.map(repo => (
            <RepoCard
              key={repo.repo_id}
              repo={repo}
              csrf={me.csrf}
              onRemove={id => setRepos(rs => rs?.filter(r => r.repo_id !== id) ?? null)}
            />
          ))
        )}
      </main>
    </>
  )
}
