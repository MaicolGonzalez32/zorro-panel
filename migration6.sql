-- ====== Órdenes extra al deco (instalar app, borrar datos, reiniciar) ======
-- Admin cualquiera, revendedor solo los suyos.
-- NO permite 'desbloquear'/'bloquear' por aquí (esos van por su función que cobra crédito).
create or replace function zorro_deco_orden(p_token text,p_deco_id uuid,p_tipo text,p_payload jsonb)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin
  s:=_zorro_auth(p_token);
  if p_tipo not in ('instalar','limpiar','reiniciar','reparar') then raise exception 'TIPO_INVALIDO'; end if;
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,payload,estado) values(p_deco_id,p_tipo,p_payload,'pendiente');
  return json_build_object('ok',true);
end;$$;

grant execute on function zorro_deco_orden(text,uuid,text,jsonb) to anon, authenticated;
