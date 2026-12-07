import express, { Request, Response } from 'express'
import swaggerUi from 'swagger-ui-express'
import { swaggerDocs, swaggerExplorerOptions } from './configs/swagger.config'

const app = express()
const port = Number(process.env.API_DOCS_PORT) || 6655

app.get('/', (req: Request, res: Response) => {
    res.redirect('/api-docs')
})

// Expose the generated OpenAPI document as raw JSON so that scanners can download it
app.get('/openapi.json', (req: Request, res: Response) => {
    res.json(swaggerDocs)
})

app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDocs, swaggerExplorerOptions))

app.listen(port, () => {
    // eslint-disable-next-line no-console
    console.log(`Flowise API documentation server listening on port ${port}`)
})
