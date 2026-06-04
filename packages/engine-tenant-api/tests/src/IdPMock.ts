import { IdentityProviderHandler, IDPResponse, InitIDPAuthResult } from '../../src/index.js'

export class IdPMock implements IdentityProviderHandler<any> {
	initAuth(configuration: any, data: unknown): Promise<InitIDPAuthResult> {
		return Promise.resolve({
			authUrl: 'http://localhost',
			sessionData: { foo: 'bar' },
		})
	}

	processResponse(configuration: any, responseData: any): Promise<IDPResponse> {
		return Promise.resolve({
			externalIdentifier: configuration.externalIdentifier,
			email: configuration.email,
			emailVerified: configuration.emailVerified,
			// Surface any extra claims configured on the mock (e.g. `groups`, `department`) verbatim,
			// mirroring how real providers spread raw OIDC claims into the IDPResponse — lets tests
			// drive claim-mapping (A09). `claimMapping` itself lives on the IdP config, not here.
			...(configuration.claims ?? {}),
		})
	}

	validateConfiguration(config: unknown): any {
		return config
	}
}
