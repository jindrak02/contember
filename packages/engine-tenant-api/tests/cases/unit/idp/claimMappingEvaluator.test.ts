import { describe, expect, test } from 'bun:test'
import { ClaimMapping, evaluateClaimMapping, findForbiddenGrantRoles, parseClaimMapping } from '../../../../src/model/service/idp/index.js'

const mapping = (rules: ClaimMapping['rules'], extra: Partial<ClaimMapping> = {}): ClaimMapping => ({ rules, ...extra })

describe('evaluateClaimMapping', () => {
	test('contains matches an element of an array claim', () => {
		const result = evaluateClaimMapping(
			mapping([{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['super_admin'] }]),
			{ groups: ['All-Staff', 'IT-Admins'] },
		)
		expect(result.roles).toEqual(['super_admin'])
		expect(result.memberships).toEqual([])
	})

	test('contains matches a substring of a string claim', () => {
		const result = evaluateClaimMapping(
			mapping([{ claim: 'department', contains: 'Edito', grantRoles: ['editor'] }]),
			{ department: 'Editorial' },
		)
		expect(result.roles).toEqual(['editor'])
	})

	test('contains does not match when the value is absent', () => {
		const result = evaluateClaimMapping(
			mapping([{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['super_admin'] }]),
			{ groups: ['All-Staff'] },
		)
		expect(result.roles).toEqual([])
	})

	test('equals matches scalar and array claims', () => {
		expect(
			evaluateClaimMapping(mapping([{ claim: 'department', equals: 'Editorial', grantRoles: ['editor'] }]), { department: 'Editorial' }).roles,
		).toEqual(['editor'])
		expect(
			evaluateClaimMapping(mapping([{ claim: 'roles', equals: 'admin', grantRoles: ['super_admin'] }]), { roles: ['user', 'admin'] }).roles,
		).toEqual(['super_admin'])
		expect(
			evaluateClaimMapping(mapping([{ claim: 'department', equals: 'Editorial', grantRoles: ['editor'] }]), { department: 'Sales' }).roles,
		).toEqual([])
	})

	test('a rule with no condition matches on mere presence (but not false)', () => {
		expect(evaluateClaimMapping(mapping([{ claim: 'mfa', grantRoles: ['trusted'] }]), { mfa: true }).roles).toEqual(['trusted'])
		expect(evaluateClaimMapping(mapping([{ claim: 'mfa', grantRoles: ['trusted'] }]), { mfa: false }).roles).toEqual([])
		expect(evaluateClaimMapping(mapping([{ claim: 'mfa', grantRoles: ['trusted'] }]), {}).roles).toEqual([])
	})

	test('grants memberships and dedupes by (project, role)', () => {
		const result = evaluateClaimMapping(
			mapping([
				{ claim: 'department', equals: 'Editorial', grantMembership: { project: 'demo', role: 'editor' } },
				{ claim: 'team', equals: 'news', grantMembership: { project: 'demo', role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] } },
			]),
			{ department: 'Editorial', team: 'news' },
		)
		expect(result.memberships).toEqual([{ project: 'demo', role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }])
	})

	test('multiple matching rules accumulate distinct roles', () => {
		const result = evaluateClaimMapping(
			mapping([
				{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['super_admin'] },
				{ claim: 'groups', contains: 'Editors', grantRoles: ['editor', 'super_admin'] },
			]),
			{ groups: ['IT-Admins', 'Editors'] },
		)
		expect([...result.roles].sort()).toEqual(['editor', 'super_admin'])
	})
})

describe('parseClaimMapping', () => {
	test('returns null when no mapping is configured', () => {
		expect(parseClaimMapping({})).toBeNull()
		expect(parseClaimMapping({ claimMapping: null })).toBeNull()
	})

	test('parses a valid mapping with defaults left unset', () => {
		const parsed = parseClaimMapping({
			claimMapping: { rules: [{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['super_admin'] }] },
		})
		expect(parsed?.rules).toHaveLength(1)
		expect(parsed?.syncPolicy).toBeUndefined()
		expect(parsed?.unmatched).toBeUndefined()
	})

	test('throws on a malformed mapping rather than silently dropping it', () => {
		expect(() => parseClaimMapping({ claimMapping: { rules: [{ contains: 'x' }] } })).toThrow()
	})
})

describe('findForbiddenGrantRoles', () => {
	test('flags protected roles a mapping tries to grant', () => {
		expect(findForbiddenGrantRoles(mapping([
			{ claim: 'groups', contains: 'IT', grantRoles: ['editor', 'super_admin'] },
			{ claim: 'groups', contains: 'Ops', grantRoles: ['project_creator'] },
		]))).toEqual(['super_admin', 'project_creator'])
	})

	test('dedupes repeated protected roles', () => {
		expect(findForbiddenGrantRoles(mapping([
			{ claim: 'a', equals: '1', grantRoles: ['super_admin'] },
			{ claim: 'b', equals: '2', grantRoles: ['super_admin'] },
		]))).toEqual(['super_admin'])
	})

	test('returns empty for a mapping that grants only non-protected roles or memberships', () => {
		expect(findForbiddenGrantRoles(mapping([
			{ claim: 'groups', contains: 'Editors', grantRoles: ['editor'] },
			{ claim: 'dept', equals: 'Sales', grantMembership: { project: 'demo', role: 'admin' } },
		]))).toEqual([])
	})
})
