const express = require('express')
const cors = require('cors')
// Import the detection function from the detector script
const { runScan } = require('./detector') // Assuming runScan is exported

const app = express()
const PORT = 5000

app.use(cors())

app.get('/api/scan', async (req, res) => {
	try {
		// Run the main detection logic
		const report = await runScan()
		// Send the JSON report directly to the frontend
		res.json(report)
	} catch (error) {
		console.error('API Scan Error:', error)
		res.status(500).json({
			status: 'ERROR',
			message: 'Failed to complete security scan.',
			details: error.message,
		})
	}
})

app.listen(PORT, () => {
	console.log(`Node.js Detector API running on http://localhost:${PORT}`)
})
