import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError, UNAUTHORIZED_EVENT, get, post } from './api'
import type { Me } from './types'

export type AuthState =
  | { status: 'loading' }
  | { status: 'anonymous' }
  | { status: 'unavailable' }
  | { status: 'ready'; me: Me }

interface AuthApi {
  state: AuthState
  login: (email: string, password: string) => Promise<void>
  register: (email: string, password: string, name: string) => Promise<void>
  logout: () => Promise<void>
  refresh: () => Promise<void>
}

const AuthContext = createContext<AuthApi | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [state, setState] = useState<AuthState>({ status: 'loading' })

  const refresh = useCallback(async () => {
    try {
      const me = await get<Me>('/auth/me')
      setState({ status: 'ready', me })
    } catch (error) {
      const expired = error instanceof ApiError && error.status === 401
      setState(expired ? { status: 'anonymous' } : { status: 'unavailable' })
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    const onUnauthorized = () => {
      queryClient.clear()
      setState({ status: 'anonymous' })
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
  }, [queryClient])

  const login = useCallback(
    async (email: string, password: string) => {
      await post('/auth/login', { email, password })
      queryClient.clear()
      await refresh()
    },
    [queryClient, refresh],
  )

  const register = useCallback(
    async (email: string, password: string, name: string) => {
      await post('/auth/register', { email, password, name })
      queryClient.clear()
      await refresh()
    },
    [queryClient, refresh],
  )

  const logout = useCallback(async () => {
    try {
      await post('/auth/logout')
    } finally {
      queryClient.clear()
      setState({ status: 'anonymous' })
    }
  }, [queryClient])

  const value = useMemo<AuthApi>(
    () => ({ state, login, register, logout, refresh }),
    [state, login, register, logout, refresh],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthApi {
  const value = useContext(AuthContext)
  if (value === null) throw new Error('useAuth must be used inside AuthProvider')
  return value
}
