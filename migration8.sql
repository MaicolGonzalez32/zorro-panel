-- ====== LOGS (errores y eventos de cada deco, para revisar bugs) ======
create table if not exists logs (
  id uuid primary key default gen_random_uuid(),
  deco_id uuid references decos(id),
  nivel text default 'info',   -- info / warn / error
  msg text,
  creado timestamptz default now()
);
alter table logs enable row level security;
revoke all on logs from anon, authenticated;
create index if not exists logs_deco_idx on logs(deco_id, creado desc);

-- El deco reporta un log/error
create or replace function zorro_deco_log(p_device_token text, p_nivel text, p_msg text)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare d decos;
begin
  d:=_zorro_deco(p_device_token);
  insert into logs(deco_id,nivel,msg) values(d.id,coalesce(p_nivel,'info'),left(p_msg,2000));
  -- mantener solo los últimos 200 por deco
  delete from logs where deco_id=d.id and id not in
    (select id from logs where deco_id=d.id order by creado desc limit 200);
  return json_build_object('ok',true);
end;$$;

-- Admin/revendedor lee logs (de un deco, o de todos los suyos)
create or replace function zorro_logs(p_token text, p_deco_id uuid)
returns json language plpgsql security definer set search_path=public,extensions,pg_temp as $$
declare s sesiones;
begin
  s:=_zorro_auth(p_token);
  if p_deco_id is not null then
    if s.rol<>'admin' and not exists(select 1 from decos where id=p_deco_id and reseller_id=s.user_id)
      then raise exception 'FORBIDDEN'; end if;
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       where l.deco_id=p_deco_id order by l.creado desc limit 100) x);
  elsif s.rol='admin' then
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       order by l.creado desc limit 120) x);
  else
    return (select coalesce(json_agg(x),'[]'::json) from
      (select l.id,l.deco_id,l.nivel,l.msg,l.creado,d.mac from logs l join decos d on d.id=l.deco_id
       where d.reseller_id=s.user_id order by l.creado desc limit 120) x);
  end if;
end;$$;

grant execute on function zorro_deco_log(text,text,text), zorro_logs(text,uuid) to anon, authenticated;
