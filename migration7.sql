-- ====== VER PANTALLA DEL DECO (tipo AnyDesk, por capturas) ======
alter table decos add column if not exists pantalla text;        -- última captura (jpeg base64)
alter table decos add column if not exists watch_until timestamptz; -- hasta cuándo el deco debe capturar

-- Admin/owner pide ver la pantalla: activa la captura por ~30s
create or replace function zorro_deco_watch(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set watch_until=now()+interval '30 seconds' where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- El deco sube su captura de pantalla
create or replace function zorro_deco_screen(p_device_token text,p_img text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin d:=_zorro_deco(p_device_token);
  update decos set pantalla=p_img, ultimo_latido=now() where id=d.id;
  return json_build_object('ok',true);
end;$$;

-- El panel lee la captura (y mantiene vivo el "watch" mientras miran)
create or replace function zorro_deco_screen_get(p_token text,p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set watch_until=now()+interval '20 seconds' where id=p_deco_id;
  return json_build_object('ok',true,'img',d.pantalla);
end;$$;

-- Control remoto: toque (tap) o tecla (key)
create or replace function zorro_deco_input(p_token text,p_deco_id uuid,p_modo text,p_x int,p_y int,p_key text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  if p_modo not in ('tap','key') then raise exception 'MODO_INVALIDO'; end if;
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  insert into ordenes(deco_id,tipo,payload,estado)
    values(p_deco_id,'input',json_build_object('modo',p_modo,'x',p_x,'y',p_y,'key',p_key)::jsonb,'pendiente');
  return json_build_object('ok',true);
end;$$;

-- El poll ahora le dice al deco si debe capturar la pantalla
create or replace function zorro_deco_poll(p_device_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set ultimo_latido=now(), vivo='ok' where id=d.id;
  update ordenes set estado='enviada', enviada_at=now() where deco_id=d.id and estado='pendiente';
  return json_build_object('ok',true,'estado',d.estado,
    'watch',(d.watch_until is not null and d.watch_until>now()),
    'ordenes',(select coalesce(json_agg(x),'[]'::json) from
      (select id,tipo,payload from ordenes where deco_id=d.id and estado='enviada' order by creado) x));
end;$$;

grant execute on function
  zorro_deco_watch(text,uuid),
  zorro_deco_screen(text,text),
  zorro_deco_screen_get(text,uuid),
  zorro_deco_input(text,uuid,text,int,int,text)
to anon, authenticated;
