// Local server for testing: npm run serve, then curl "localhost:3000/url-safe?url=http://malware.wicar.org/data/eicar.com"
import { createServer } from "node:http";

import { handle } from "../src/handler.js";

const port = Number(process.env.PORT ?? 3000);
createServer((req, res) => void handle(req, res)).listen(port, () => console.log(`listening on ${port}`));
