import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const root = new URL("../", import.meta.url);
const mimeTypes = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".jsonl": "application/x-ndjson",
    ".log": "text/plain; charset=utf-8",
    ".png": "image/png",
    ".nft": "text/plain; charset=utf-8",
    ".sh": "text/plain; charset=utf-8",
    ".py": "text/plain; charset=utf-8",
    ".mjs": "text/plain; charset=utf-8",
};
const routes = new Set([
    "/index.html", "/demo.html", "/demo.css", "/demo.js", "/docs/validation/index.html", "/docs/development.html",
    "/lab/policy.nft", "/lab/run.sh", "/lab/test_policy.py", "/lab/check_demo.mjs", "/lab/preview_server.mjs",
]);

export async function startPreview(port, bindAddress = process.env.FAMILY_ACCESS_PREVIEW_HOST) {
    if (!bindAddress)
        throw new Error("Set FAMILY_ACCESS_PREVIEW_HOST to the preview machine's LAN IP.");
    const urlHost = bindAddress.includes(":") ? `[${bindAddress}]` : bindAddress;
    const server = createServer(async (req, res) => {
        const requestPath = req.url === "/" ? "/demo.html" : req.url;
        const evidence = /^\/docs\/validation\/\d{4}-\d{2}-\d{2}-[a-f0-9]{7}(?:-\d+)?\/[\w.-]+\.(?:html|json|jsonl|log|png|nft)$/.test(requestPath);
        if (!["GET", "HEAD"].includes(req.method) || (!routes.has(requestPath) && !evidence)) {
            res.writeHead(404).end();
            return;
        }
        try {
            const content = await readFile(new URL(requestPath.slice(1), root));
            const ext = requestPath.slice(requestPath.lastIndexOf("."));
            res.writeHead(200, {
                "Content-Type": mimeTypes[ext],
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
            }).end(req.method === "HEAD" ? undefined : content);
        } catch (error) {
            res.writeHead(error.code === "ENOENT" ? 404 : 500).end();
        }
    });
    await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, bindAddress, resolve);
    });
    return { server, origin: `http://${urlHost}:${server.address().port}` };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    const { origin } = await startPreview(Number(process.argv[2] ?? 8816));
    console.log(`Preview at ${origin}/demo.html`);
}
