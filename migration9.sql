-- ====== TIENDA POR REVENDEDOR + ALIAS (nombre) por deco ======
alter table apps  add column if not exists reseller_id uuid references resellers(id);
alter table decos add column if not exists alias text;

-- Agregar app: admin = global (reseller_id null), revendedor = suya
create or replace function zorro_app_add(p_token text,p_nombre text,p_paquete text,p_url text,p_descripcion text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; rid uuid;
begin s:=_zorro_auth(p_token);
  if s.rol='admin' then rid:=null;
  elsif s.rol='reseller' then rid:=s.user_id;
  else raise exception 'FORBIDDEN'; end if;
  insert into apps(nombre,paquete,url,descripcion,reseller_id) values(p_nombre,p_paquete,p_url,p_descripcion,rid);
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_app_toggle(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; a apps;
begin s:=_zorro_auth(p_token);
  select * into a from apps where id=p_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and a.reseller_id is distinct from s.user_id then raise exception 'FORBIDDEN'; end if;
  update apps set activa=not activa where id=p_id;
  return json_build_object('ok',true);
end;$$;

create or replace function zorro_app_del(p_token text,p_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; a apps;
begin s:=_zorro_auth(p_token);
  select * into a from apps where id=p_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and a.reseller_id is distinct from s.user_id then raise exception 'FORBIDDEN'; end if;
  delete from apps where id=p_id;
  return json_build_object('ok',true);
end;$$;

-- Ponerle nombre (alias) a un deco
create or replace function zorro_deco_rename(p_token text,p_deco_id uuid,p_alias text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones; d decos;
begin s:=_zorro_auth(p_token);
  select * into d from decos where id=p_deco_id; if not found then raise exception 'NO_EXISTE'; end if;
  if s.rol<>'admin' and d.reseller_id<>s.user_id then raise exception 'FORBIDDEN'; end if;
  update decos set alias=left(p_alias,60) where id=p_deco_id;
  return json_build_object('ok',true);
end;$$;

-- Estado: decos con alias y telemetría; apps por dueño (admin todas / revendedor suyas+globales)
create or replace function zorro_state(p_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if s.rol='admin' then
    return json_build_object(
      'role','admin','name',s.nombre,
      'resellers',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,usuario,ilimitado,creditos,nivel,estado,codigo,creado from resellers order by creado) x),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,alias,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas order by creado desc) x),
      'vouchers',(select coalesce(json_agg(x),'[]'::json) from (select id,codigo,creditos,usado,usado_por,creado from vouchers order by creado desc) x),
      'accesos',(select coalesce(json_agg(x),'[]'::json) from (select nombre,rol,creado from accesos order by creado desc limit 60) x),
      'apps',(select coalesce(json_agg(x),'[]'::json) from (select a.id,a.nombre,a.paquete,a.url,a.descripcion,a.activa,a.reseller_id,coalesce(r.nombre,'Global (admin)') as dueno,true as propia,a.creado from apps a left join resellers r on r.id=a.reseller_id order by a.creado) x)
    );
  else
    return json_build_object(
      'role','reseller','name',s.nombre,
      'me',(select json_build_object('id',id,'nombre',nombre,'creditos',creditos,'ilimitado',ilimitado,'nivel',nivel,'estado',estado) from resellers where id=s.user_id),
      'decos',(select coalesce(json_agg(x),'[]'::json) from (select id,mac,alias,operador,reseller_id,estado,cobrado,vivo,ultimo_latido,telemetria,creado from decos where reseller_id=s.user_id order by creado) x),
      'recargas',(select coalesce(json_agg(x),'[]'::json) from (select id,reseller_id,monto,referencia,estado,acreditado,creado from recargas where reseller_id=s.user_id order by creado desc) x),
      'apps',(select coalesce(json_agg(x),'[]'::json) from (select id,nombre,paquete,url,descripcion,activa,reseller_id,(reseller_id=s.user_id) as propia,case when reseller_id is null then 'Global (admin)' else 'Mía' end as dueno,creado from apps where reseller_id=s.user_id or reseller_id is null order by creado) x)
    );
  end if;
end;$$;

-- Tienda del deco: global + las de SU revendedor (el launcher la muestra)
create or replace function zorro_apps(p_device_token text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin d:=_zorro_deco(p_device_token);
  return (select coalesce(json_agg(x),'[]'::json) from
    (select nombre,paquete,url,descripcion from apps where activa and (reseller_id is null or reseller_id=d.reseller_id) order by orden,creado) x);
end;$$;

grant execute on function
  zorro_app_add(text,text,text,text,text),
  zorro_app_toggle(text,uuid),
  zorro_app_del(text,uuid),
  zorro_deco_rename(text,uuid,text),
  zorro_apps(text)
to anon, authenticated;
