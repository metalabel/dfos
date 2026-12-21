import app from '../src/index';

export const onRequest: PagesFunction = (ctx) => app.fetch(ctx.request, ctx.env);
