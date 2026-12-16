import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useTheme } from '../theme'

function ShieldMark() {
  return <svg viewBox="0 0 40 40" aria-hidden="true">
    <path d="M20 3.5 34 9v10.2c0 8.8-5.9 14.8-14 17.3C11.9 34 6 28 6 19.2V9l14-5.5Z" />
    <path d="m14.5 20 3.6 3.6 7.8-8" />
  </svg>
}

function ThemeIcon({ theme }: { theme: 'light' | 'dark' }) {
  return <svg viewBox="0 0 24 24" aria-hidden="true">
    {theme === 'dark'
      ? <><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/></>
      : <path d="M20.5 15.1A8.6 8.6 0 0 1 8.9 3.5 8.8 8.8 0 1 0 20.5 15.1Z"/>}
  </svg>
}

export function AuthFrame({ eyebrow, title, description, children }: {
  eyebrow: string
  title: string
  description: string
  children: ReactNode
}) {
  const { theme, toggleTheme } = useTheme()
  return (
    <main className="auth-stage">
      <div className="auth-grid-texture" aria-hidden="true" />
      <section className="auth-visual">
        <Link to="/login" className="auth-brand">
          <span className="auth-brand-mark"><ShieldMark /></span>
          <span>CYBERSHIELD<small>SECURITY OPERATIONS</small></span>
        </Link>
        <div className="auth-visual-content">
          <div className="auth-kicker"><i /> SECURITY, IN FOCUS</div>
          <h2>See risk clearly.<br /><span>Act with confidence.</span></h2>
          <p>One calm, clear view of the signals protecting your systems.</p>
        </div>
        <div className="auth-security-art" aria-hidden="true">
          <div className="auth-art-orbit auth-art-orbit-a" />
          <div className="auth-art-orbit auth-art-orbit-b" />
          <div className="auth-art-orbit auth-art-orbit-c" />
          <div className="auth-art-sweep" />
          <div className="auth-art-core"><ShieldMark /><i /></div>
          <div className="auth-art-node auth-art-node-a"><b>01</b><span>NETWORK</span></div>
          <div className="auth-art-node auth-art-node-b"><b>02</b><span>IDENTITY</span></div>
          <div className="auth-art-node auth-art-node-c"><b>03</b><span>RESPONSE</span></div>
          <div className="auth-art-readout"><i /> LIVE MONITORING <b>ACTIVE</b></div>
        </div>
        <div className="auth-visual-foot"><span>BUILT FOR THE MOMENT</span><span>01 <i>/</i> 03</span></div>
      </section>

      <section className="auth-side">
        <button className="auth-theme-toggle" onClick={toggleTheme} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`} title={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}>
          <ThemeIcon theme={theme} />
        </button>
        <div className="auth-card-stack">
          <div className="auth-card-depth auth-depth-back" aria-hidden="true" />
          <div className="auth-card-depth auth-depth-front" aria-hidden="true" />
          <div className="auth-form-panel">
            <div className="auth-card-lock"><ShieldMark /><span>ENCRYPTED SESSION</span></div>
            <div className="auth-form-heading">
              <div className="eyebrow">{eyebrow}</div>
              <h1>{title}</h1>
              <p>{description}</p>
            </div>
            {children}
            <div className="auth-card-assurance"><span><i /> PROTECTED CONNECTION</span><span>256-BIT ENCRYPTION</span></div>
          </div>
        </div>
      </section>
    </main>
  )
}
