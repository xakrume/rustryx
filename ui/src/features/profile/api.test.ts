import { http, HttpResponse } from 'msw'
import { beforeEach, describe, expect, it } from 'vitest'
import { getCsrfToken, setCsrfToken } from '@/api/csrf'
import { server } from '@/test/server'
import { changeMyPassword } from './api'

const change = () => changeMyPassword('the old password', 'a brand new password 1')

const passwordAnswers = (status: number, code?: string) =>
  http.put('/api/v1/me/password', () =>
    code === undefined
      ? new HttpResponse(null, { status })
      : HttpResponse.json({ error: { code, message: code } }, { status }),
  )

const newToken = http.get('/api/v1/auth/csrf', () =>
  HttpResponse.json({ csrf_token: 'of-the-new-session' }),
)

/**
 * The shared client repairs a stale token by itself, but uploads and direct calls read the one in
 * memory, so it has to be the token of the session that the change started.
 */
describe('the CSRF token after a password change', () => {
  beforeEach(() => setCsrfToken('of-the-old-session'))

  it('is the one of the new session', async () => {
    server.use(passwordAnswers(204), newToken)
    await change()
    expect(getCsrfToken()).toBe('of-the-new-session')
  })

  it('is renewed when only the audit record of the change is missing', async () => {
    server.use(passwordAnswers(503, 'store_unavailable'), newToken)
    await expect(change()).rejects.toMatchObject({ code: 'store_unavailable' })
    expect(getCsrfToken()).toBe('of-the-new-session')
  })

  it('is forgotten, and the change still succeeds, when the new one cannot be read', async () => {
    server.use(
      passwordAnswers(204),
      http.get('/api/v1/auth/csrf', () => HttpResponse.error()),
    )
    await change()
    expect(getCsrfToken()).toBeNull()
  })

  it('stays when the password was not changed', async () => {
    server.use(passwordAnswers(401, 'invalid_credentials'))
    await expect(change()).rejects.toMatchObject({ code: 'invalid_credentials' })
    expect(getCsrfToken()).toBe('of-the-old-session')
  })
})
