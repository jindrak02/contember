import { describe, expect, test } from 'bun:test'
import { buildOIDCLogoutUrl } from '../../../../src/model/service/idp/providers/OIDCHelpers.js'

const clientWith = (endSessionEndpoint: string | undefined) => {
	const captured: { params?: any } = {}
	const client = {
		issuer: { metadata: { end_session_endpoint: endSessionEndpoint } },
		endSessionUrl: (params: any) => {
			captured.params = params
			const sp = new URLSearchParams()
			if (params.id_token_hint) {
				sp.set('id_token_hint', params.id_token_hint)
			}
			if (params.post_logout_redirect_uri) {
				sp.set('post_logout_redirect_uri', params.post_logout_redirect_uri)
			}
			if (params.state) {
				sp.set('state', params.state)
			}
			const q = sp.toString()
			return q ? `${endSessionEndpoint}?${q}` : (endSessionEndpoint as string)
		},
	} as any
	return { client, captured }
}

describe('buildOIDCLogoutUrl', () => {
	test('no end_session_endpoint → null (graceful fallback)', () => {
		const { client } = clientWith(undefined)
		expect(buildOIDCLogoutUrl(client, { idToken: 'id-1' })).toBeNull()
	})

	test('builds URL with id_token_hint and post_logout_redirect_uri', () => {
		const { client, captured } = clientWith('https://idp.example.com/logout')
		const url = buildOIDCLogoutUrl(client, { idToken: 'id-1', postLogoutRedirectUri: 'https://app.example.com/' })
		expect(captured.params).toEqual({ id_token_hint: 'id-1', post_logout_redirect_uri: 'https://app.example.com/' })
		expect(url).toBe('https://idp.example.com/logout?id_token_hint=id-1&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2F')
	})

	test('omits absent optional params (no id_token / redirect)', () => {
		const { client, captured } = clientWith('https://idp.example.com/logout')
		const url = buildOIDCLogoutUrl(client, {})
		expect(captured.params).toEqual({})
		expect(url).toBe('https://idp.example.com/logout')
	})

	test('forwards state for CSRF round-tripping', () => {
		const { client, captured } = clientWith('https://idp.example.com/logout')
		buildOIDCLogoutUrl(client, { idToken: 'id-1', state: 'xyz' })
		expect(captured.params.state).toBe('xyz')
	})
})
