import { BinaryLike } from 'node:crypto'
import { DatabaseContext } from '../utils/index.js'
import { Operator, SelectBuilder } from '@contember/database'
import { Config } from '../type/Config.js'

/**
 * Risk weights per signal (A03 v1). Cumulative: a login from a new country on a
 * new device scores HIGH + MEDIUM. Chosen so that the shipped default thresholds
 * (email >= 1, step-up >= 3) map intuitively to "any single low signal emails,
 * a high signal steps up".
 */
export const RiskWeight = {
	/** New country (from the trusted reverse-proxy geo header). */
	newCountry: 3,
	/** New user-agent fingerprint. */
	newDevice: 2,
	/** New IP / IP-prefix. */
	newIpPrefix: 1,
} as const

export type RiskAction = 'allow' | 'email' | 'stepUp'

export interface LoginSignals {
	/** Country code from the trusted geo header, or null when unavailable. */
	readonly geoCountry: string | null
	/** Hash of the client user-agent, or null when no UA was provided. */
	readonly deviceFingerprint: string | null
	/** Client IP, or null when unavailable. */
	readonly ip: string | null
}

export interface PriorLogin {
	readonly geoCountry: string | null
	readonly deviceFingerprint: string | null
	readonly ip: string | null
}

export interface RiskAssessment {
	readonly score: number
	readonly action: RiskAction
	/** Greppable list of which signals fired, e.g. ['new_country', 'new_device']. */
	readonly reasons: readonly string[]
}

/**
 * A03 — sign-in anomaly detection (v1). Runs after password verification (and any
 * standing MFA), before a session is issued. Pure scoring lives in {@link score};
 * {@link analyze} loads the comparison history and applies the configured policy.
 *
 * v1 scope (locked): no GeoIP DB — country comes from a trusted reverse-proxy
 * header read through the same trust gate as the forwarded IP/UA. No
 * impossible-travel detection. Opt-in, disabled by default.
 */
export class LoginRiskAnalyzer {
	constructor(
		private readonly hash: (value: BinaryLike, algo: string) => Buffer,
	) {}

	/**
	 * Deterministic user-agent fingerprint: a hex sha256 of the raw UA. We never
	 * store the raw UA in a second column nor any cross-site fingerprint — just a
	 * stable hash so "same browser" comparisons work without retaining the string.
	 * Returns null for an absent/empty UA.
	 */
	fingerprint(userAgent: string | undefined | null): string | null {
		if (!userAgent) {
			return null
		}
		return this.hash(userAgent, 'sha256').toString('hex')
	}

	/**
	 * Pure scoring. Compares the current sign-in's signals against the set of prior
	 * successful logins. A signal only fires when (a) the current value is known and
	 * (b) it is absent from history. With no history (first-ever login or empty
	 * window) nothing fires — there is no baseline to deviate from, so the login is
	 * treated as known.
	 */
	score(current: LoginSignals, history: readonly PriorLogin[], config: Config['login']['anomalyDetection']): RiskAssessment {
		const reasons: string[] = []
		let total = 0

		if (history.length === 0) {
			return { score: 0, action: 'allow', reasons }
		}

		if (current.geoCountry !== null) {
			const known = history.some(h => h.geoCountry !== null && h.geoCountry === current.geoCountry)
			if (!known) {
				total += RiskWeight.newCountry
				reasons.push('new_country')
			}
		}

		const currentFingerprint = current.deviceFingerprint
		if (currentFingerprint !== null) {
			const known = history.some(h => h.deviceFingerprint === currentFingerprint)
			if (!known) {
				total += RiskWeight.newDevice
				reasons.push('new_device')
			}
		}

		const currentPrefix = ipPrefix(current.ip)
		if (currentPrefix !== null) {
			const known = history.some(h => ipPrefix(h.ip) === currentPrefix)
			if (!known) {
				total += RiskWeight.newIpPrefix
				reasons.push('new_ip_prefix')
			}
		}

		return { score: total, action: this.decide(total, config), reasons }
	}

	private decide(total: number, config: Config['login']['anomalyDetection']): RiskAction {
		// step-up wins over email when both thresholds are crossed. A threshold of 0
		// would always fire, so it is only meaningful when the feature is enabled.
		if (total >= config.stepUpThreshold) {
			return 'stepUp'
		}
		if (total >= config.emailThreshold) {
			return 'email'
		}
		return 'allow'
	}

	/**
	 * Loads the last N successful logins for the person and scores the current
	 * sign-in against them. Returns `allow` with no DB work when the feature is
	 * disabled (the default), so an opted-out deployment runs exactly as before.
	 */
	async analyze(
		dbContext: DatabaseContext,
		personId: string,
		current: LoginSignals,
		config: Config['login']['anomalyDetection'],
	): Promise<RiskAssessment> {
		if (!config.enabled) {
			return { score: 0, action: 'allow', reasons: [] }
		}

		const limit = Math.max(1, config.historySize)
		const rows = await SelectBuilder.create<{ geo_country: string | null; device_fingerprint: string | null; ip_address: string | null }>()
			.select(['person_auth_log', 'geo_country'])
			.select(['person_auth_log', 'device_fingerprint'])
			.select(['person_auth_log', 'ip_address'])
			.from('person_auth_log')
			.where(it =>
				it
					.compare(['person_auth_log', 'person_id'], Operator.eq, personId)
					.compare(['person_auth_log', 'type'], Operator.eq, 'login')
					.compare(['person_auth_log', 'success'], Operator.eq, true)
			)
			.orderBy(['person_auth_log', 'created_at'], 'desc')
			.limit(limit)
			.getResult(dbContext.client)

		const history: PriorLogin[] = rows.map(row => ({
			geoCountry: row.geo_country,
			deviceFingerprint: row.device_fingerprint,
			ip: row.ip_address,
		}))

		return this.score(current, history, config)
	}
}

/**
 * Coarsens an IP to a prefix so a roaming client on the same network is treated
 * as "known": /24 for IPv4, /48 for IPv6 (the typical site-allocation boundary).
 * Returns null for an absent or unparseable address. Intentionally string-based
 * to avoid pulling a parser onto the sign-in hot path; both representations are
 * normalized enough for an equality compare against stored values.
 */
export const ipPrefix = (ip: string | null): string | null => {
	if (!ip) {
		return null
	}
	const trimmed = ip.trim()
	if (trimmed.length === 0) {
		return null
	}
	// IPv4-mapped IPv6 (::ffff:a.b.c.d) → treat as the embedded IPv4.
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed)
	const value = mapped ? mapped[1] : trimmed
	if (value.includes('.') && !value.includes(':')) {
		const octets = value.split('.')
		if (octets.length === 4) {
			return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`
		}
		return value
	}
	if (value.includes(':')) {
		// Expand to the first three hextets (/48). Handles `::` compression loosely;
		// an exact match against another login from the same allocation still holds.
		const groups = value.split(':')
		const head = groups.slice(0, 3).map(g => g === '' ? '0' : g)
		while (head.length < 3) {
			head.push('0')
		}
		return `${head.join(':')}::/48`
	}
	return value
}
