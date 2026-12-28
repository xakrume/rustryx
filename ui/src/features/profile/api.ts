import { api } from '@/api/client'
import { setCsrfToken } from '@/api/csrf'
import { isApiError } from '@/api/errors'
import { unwrap } from '@/api/request'

/**
 * `PUT /me/password`: 204 and the session cookie is reissued; no password is ever returned. A 503
 * can mean that the password was changed and only its audit record is missing; that answer carries
 * the cookies of a new session too.
 */
export async function changeMyPassword(current: string, next: string): Promise<void> {
  try {
    await unwrap(
      api.PUT('/api/v1/me/password', {
        body: { current_password: current, new_password: next },
      }),
    )
  } catch (error) {
    if (isApiError(error) && error.status === 503) await renewCsrfToken()
    throw error
  }
  await renewCsrfToken()
}

/**
 * The CSRF token is bound to the session id, so the one in memory ended with the old session.
 * Without an answer the token stays unset: the cookie is read instead, and the shared client asks
 * again after a `csrf_rejected`. The password is changed either way, so this never fails the call.
 */
async function renewCsrfToken(): Promise<void> {
  setCsrfToken(null)
  try {
    const fresh = await api.GET('/api/v1/auth/csrf')
    if (fresh.data) setCsrfToken(fresh.data.csrf_token)
  } catch {
    // Nothing to report: see above.
  }
}

/** `POST /me/actions/sign-out-everywhere`: every session of the caller ends, cookies are cleared. */
export async function signOutEverywhere(): Promise<void> {
  await unwrap(api.POST('/api/v1/me/actions/sign-out-everywhere'))
}
