export function GET() {
  return Response.json({
    status: 'ok',
    version: '0.1.0',
    service: 'npmvc',
    timestamp: new Date().toISOString(),
  });
}
