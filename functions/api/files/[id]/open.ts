import { open } from '../../../../server/handlers';
import type { Env } from '../../../../server/env';

export const onRequestPost: PagesFunction<Env, 'id'> = (ctx) =>
  open(ctx.request, ctx.env, ctx, typeof ctx.params.id === 'string' ? ctx.params.id : '');
