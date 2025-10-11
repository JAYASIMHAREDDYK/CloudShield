export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export const validate = (schema, input) => {
  const parsed = schema.safeParse(input);
  if (parsed.success) return parsed.data;
  const issue = parsed.error.issues[0];
  const field = issue.path.join('.');
  throw new HttpError(400, field ? field + ': ' + issue.message : issue.message);
};

export function errors(log) {
  return (error, req, res, next) => {
    if (res.headersSent) return next(error);
    const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600 ? error.status : 500;
    if (status >= 500) log.error({ requestId: res.locals.requestId, errorType: error.name }, 'Request failed');
    const publicMessages = { 400: 'Invalid request', 413: 'Request body is too large', 415: 'Unsupported body format' };
    res.status(status).json({
      error: error instanceof HttpError && status < 500 ? error.message :
        (publicMessages[status] ?? 'Request unavailable'),
      requestId: res.locals.requestId,
    });
  };
}

export function boundedServer(server) {
  server.requestTimeout = 10000;
  server.headersTimeout = 7000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 80;
  server.maxRequestsPerSocket = 500;
  return server;
}
