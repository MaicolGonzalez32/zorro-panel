-- ================= ZORRO · FUNCIONES DEL DECO (APK) =================
-- Columnas extra para el deco
alter table decos add column if not exists device_token text;
alter table decos add column if not exists telemetria jsonb;
create index if not exists decos_device_token_idx on decos(device_token);
alter table ordenes add column if not exists enviada_at timestamptz;

-- ===== El deco se registra y obtiene su propio token =====
-- Si la MAC ya existe, devuelve/renueva su token. Si no, crea el deco (pendiente).
create or replace function zorro_deco_register(p_mac text, p_operador text, p_codigo text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos; rid uuid; tok text;
begin
  if p_codigo is not null and length(trim(p_codigo))>0 then
    select id into rid from resellers where upper(codigo)=upper(trim(p_codigo));
  end if;
  select * into d from decos where mac=p_mac;
  tok:=encode(gen_random_bytes(24),'hex');
  if found then
    update decos set device_token=tok, operador=coalesce(p_operador,operador),
      reseller_id=coalesce(reseller_id,rid), vivo='ok', ultimo_latido=now() where id=d.id;
  else
    insert into decos(mac,operador,reseller_id,estado,cobrado,vivo,device_token,ultimo_latido)
      values(p_mac,p_operador,rid,'pendiente',false,'ok',tok,now());
  end if;
  return json_build_object('ok',true,'device_token',tok);
end;$$;

-- ===== Validar token de deco =====
create or replace function _zorro_deco(p_token text)
returns decos language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  select * into d from decos where device_token=p_token;
  if not found then raise exception 'DEVICE_AUTH'; end if;
  return d;
end;$$;
revoke all on function _zorro_deco(text) from public, anon, authenticated;

-- ===== Heartbeat + telemetría (RAM, almacenamiento, temp, apps, etc.) =====
create or replace function zorro_deco_heartbeat(p_device_token text, p_telemetria jsonb)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set ultimo_latido=now(), vivo='ok', telemetria=coalesce(p_telemetria,telemetria) where id=d.id;
  return json_build_object('ok',true,'estado',d.estado);
end;$$;

-- ===== El deco pide sus órdenes pendientes =====
create or replace function zorro_deco_poll(p_device_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update decos set ultimo_latido=now(), vivo='ok' where id=d.id;
  update ordenes set estado='enviada', enviada_at=now()
    where deco_id=d.id and estado='pendiente';
  return json_build_object('ok',true,'estado',d.estado,
    'ordenes',(select coalesce(json_agg(x),'[]'::json) from
      (select id,tipo,payload from ordenes where deco_id=d.id and estado='enviada' order by creado) x));
end;$$;

-- ===== El deco reporta el resultado de una orden =====
create or replace function zorro_deco_report(p_device_token text, p_orden_id uuid, p_ok boolean, p_resultado text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  update ordenes set estado=case when p_ok then 'hecha' else 'fallida' end,
    resultado=p_resultado, ejecutado=now()
    where id=p_orden_id and deco_id=d.id;
  return json_build_object('ok',true);
end;$$;

-- ===== Permisos: el deco (llave pública) solo puede llamar estas =====
grant execute on function
  zorro_deco_register(text,text,text),
  zorro_deco_heartbeat(text,jsonb),
  zorro_deco_poll(text),
  zorro_deco_report(text,uuid,boolean,text)
to anon, authenticated;
