import { createContext, useContext, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError } from './api'
import type { AuthUser } from './types'

interface AuthContextValue {
  user: AuthUser | null
  isLoading: boolean
  /** true only when we positively know the backend/auth DB is unreachable —
   * distinct from "not logged in", so the UI can tell those apart instead of
   * just bouncing to /login with no explanation. */
  authUnavailable: boolean
  refetch: () => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const query = useQuery({
    queryKey: ['auth-me'],
    queryFn: api.me,
    retry: false,
    refetchOnWindowFocus: true,
  })

  const is401 = query.error instanceof ApiError && query.error.status === 401
  const authUnavailable = !!query.error && !is401

  return (
    <AuthContext.Provider
      value={{
        user: query.data ?? null,
        isLoading: query.isLoading,
        authUnavailable,
        refetch: () => query.refetch(),
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}

/** Call after a successful login/register to immediately reflect the new
 * session everywhere `useAuth()` is read, without waiting for a refetch. */
export function useInvalidateAuth() {
  const queryClient = useQueryClient()
  return () => queryClient.invalidateQueries({ queryKey: ['auth-me'] })
}
