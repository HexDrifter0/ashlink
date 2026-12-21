import { meta } from '../../../../server/handlers';
import type { Env } from '../../../../server/env';

export const onRequestGet: PagesFunction<Env, 'id'> = (ctx) =>
  meta(ctx.request, ctx.env, ctx, typeof ctx.params.id === 'string' ? ctx.params.id : '');
