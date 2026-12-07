import { useEffect, useState } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { api, type MeResponse } from './api'
import Dashboard from './pages/Dashboard'
import RepoDetail from './pages/RepoDetail'

export default function App() {
  const [me, setMe] = useState<MeResponse | null | 'loading'>('loading')

  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null))
  }, [])

  if (me === 'loading') return <div className="page-center">Loading…</div>

  if (!me) {
    // Not signed in — redirect browser to Flask OAuth route
    window.location.href = '/auth/github'
    return null
  }

  return (
    <Routes>
      <Route path="/" element={<Dashboard me={me} onMeChange={setMe} />} />
      <Route path="/repos/:id" element={<RepoDetail me={me} />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
