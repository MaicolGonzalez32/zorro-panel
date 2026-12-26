-- ====== Revendedores autorizan sus PROPIOS decos (self-service) ======
-- Admin: cualquier deco. Revendedor: solo los suyos.
-- Ilimitado = gratis e instantáneo. Limitado = gasta 1 crédito (bloquea si no tiene).
create or replace function zorro_deco_authorize(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos; r resellers;
begin
  s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id;
  if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  if not d.cobrado and d.reseller_id is not null then
    select * into r from resellers where id=d.reseller_id;
    if found and not r.ilimitado then
      if coalesce(r.creditos,0) < 1 then raise exception 'SIN_CREDITOS'; end if;
      update resellers set creditos=creditos-1 where id=r.id;
    end if;
    update decos set estado='autorizado', cobrado=true where id=p_deco_id;
  else
    update decos set estado='autorizado' where id=p_deco_id;
  end if;
  insert into ordenes(deco_id,tipo,estado) values(p_deco_id,'desbloquear','pendiente');
  return json_build_object('ok',true);
end;$$;
