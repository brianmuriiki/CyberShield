import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <main className="narrow">
      <h1>Page not found</h1>
      <p>
        <Link to="/">Back to the overview</Link>
      </p>
    </main>
  )
}
