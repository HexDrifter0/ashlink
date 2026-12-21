import { create, revoke } from '../../../server/handlers';
import type { Env } from '../../../server/env';

const idOf = (params: Record<string, string | string[]>): string => (typeof params.id === 'string' ? params.id : '');

export const onRequestPost: PagesFunction<Env, 'id'> = (ctx) => create(ctx.request, ctx.env, ctx, idOf(ctx.params));
export const onRequestDelete: PagesFunction<Env, 'id'> = (ctx) => revoke(ctx.request, ctx.env, ctx, idOf(ctx.params));
