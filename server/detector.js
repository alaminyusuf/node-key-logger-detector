const os = require('os')
const {
	readValueKey,
	// --- FIX: Import constants directly ---
	HKEY_CURRENT_USER,
	HKEY_LOCAL_MACHINE,
} = require('@vscode/windows-registry')

// --- FIX: Dynamic Import of ps-list remains for the CJS/ESM compatibility ---
async function importPsList() {
	try {
		const psListModule = await import('ps-list')
		return psListModule.default
	} catch (e) {
		console.error("Failed to dynamically import 'ps-list'.", e)
		return () => [] // Return a safe function that returns an empty array on failure
	}
}
// --------------------------------------------------------------------------

// --- Configuration ---
const KNOWN_GOOD_PATHS = ['C:\\Program Files', 'C:\\Windows\\System32']
const SUSPICIOUS_REG_KEYS = [
	// --- FIX: Use directly imported constants ---
	{
		hive: HKEY_CURRENT_USER,
		key: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run',
	},
	{
		hive: HKEY_LOCAL_MACHINE,
		key: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run',
	},
]

/**
 * Checks if a process path is highly suspicious based on its location.
 * [analyzeProcessPath function body remains the same]
 */
function analyzeProcessPath(exePath) {
	if (!exePath) return 0.0

	const tempDir = os.tmpdir().toLowerCase()
	const appData = (process.env.APPDATA || os.homedir()).toLowerCase()
	const lowerExePath = exePath.toLowerCase()

	if (lowerExePath.includes(tempDir) || lowerExePath.includes(appData)) {
		return 0.8
	}

	if (
		KNOWN_GOOD_PATHS.some((path) =>
			lowerExePath.startsWith(path.toLowerCase())
		)
	) {
		return 0.1
	}

	return 0.5
}

/**
 * Scans all running processes and flags those with suspicious executable paths.
 */
async function scanProcesses() {
	const suspiciousProcesses = []
	const psList = await importPsList() // Call the dynamic import function

	try {
		const processes = await psList()

		for (const proc of processes) {
			const exePath = proc.path || proc.cmd || ''
			const riskScore = analyzeProcessPath(exePath)

			if (riskScore > 0.5) {
				suspiciousProcesses.push({
					pid: proc.pid,
					name: proc.name,
					path: exePath,
					risk: riskScore,
					reason: 'Suspicious path (volatile or non-standard directory)',
				})
			}
		}
	} catch (error) {
		console.error('Error scanning processes:', error.message)
	}
	return suspiciousProcesses
}

/**
 * Scans critical Windows Registry 'Run' keys for unauthorized persistence entries.
 */
async function scanRegistryPersistence() {
	const suspiciousEntries = []

	for (const { hive, key } of SUSPICIOUS_REG_KEYS) {
		try {
			const items = await readValueKey(hive, key)

			for (const item of items) {
				const value = item.data

				if (
					value &&
					!value.includes('C:\\Windows') &&
					!value.includes('Program Files')
				) {
					suspiciousEntries.push({
						// Note: The constant itself now holds the HKEY name
						key: `${hive}\\${key}`,
						name: item.name,
						value: value,
						risk: 0.9,
						reason:
							'Registry startup entry pointing to unconventional path.',
					})
				}
			}
		} catch (error) {
			if (error.code !== 'ENOENT') {
				console.warn(
					`Warning: Failed to read registry key ${hive}\\${key}.`,
					error.message
				)
			}
		}
	}
	return suspiciousEntries
}

/**
 * Executes all scans, compiles the report, and outputs it as JSON.
 */
async function runScan() {
	const processesFlagged = await scanProcesses()
	const registryFlagged = await scanRegistryPersistence()

	const totalFlags = processesFlagged.length + registryFlagged.length

	const report = {
		timestamp: new Date().toISOString(),
		status: totalFlags > 0 ? 'ALERT' : 'CLEAN',
		processes_flagged: processesFlagged,
		registry_flagged: registryFlagged,
		api_hook_status: 'N/A (Advanced API Hook check skipped for safety)',
		total_flags: totalFlags,
	}

	console.log(JSON.stringify(report, null, 2))
	return report
}

// Export the runScan function for use in server.js
module.exports = {
	runScan,
}

// Execute the scan if the file is run directly (useful for testing)
if (require.main === module) {
	runScan()
}
