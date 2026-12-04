-- Run after supabase-setup.sql in SQL Editor.
-- This enables the GitHub Pages browser client with strict RLS policies.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.ourstore_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create or replace function public.ourstore_is_admin()
returns boolean language sql stable security definer
set search_path = public, pg_temp
as $$ select exists (select 1 from public.ourstore_admins where user_id = auth.uid()) $$;
revoke all on function public.ourstore_is_admin() from public;
grant execute on function public.ourstore_is_admin() to anon, authenticated;

create or replace function public.ourstore_admin_products()
returns setof public.ourstore_products language sql stable security definer
set search_path = public, pg_temp
as $$ select p.* from public.ourstore_products p where public.ourstore_is_admin() order by p.created_at desc $$;
revoke all on function public.ourstore_admin_products() from public;
grant execute on function public.ourstore_admin_products() to authenticated;

-- The first Auth user created after this setup becomes the store administrator.
create or replace function public.ourstore_make_first_admin()
returns trigger language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  if not exists (select 1 from public.ourstore_admins) then
    insert into public.ourstore_admins(user_id) values (new.id) on conflict do nothing;
  end if;
  return new;
end $$;
drop trigger if exists ourstore_first_admin on auth.users;
create trigger ourstore_first_admin after insert on auth.users
for each row execute function public.ourstore_make_first_admin();

alter table public.ourstore_admins enable row level security;
alter table public.ourstore_products enable row level security;
alter table public.ourstore_orders enable row level security;
alter table public.ourstore_settings enable row level security;

drop policy if exists "ourstore admin sees own row" on public.ourstore_admins;
create policy "ourstore admin sees own row" on public.ourstore_admins
  for select to authenticated using (user_id = auth.uid());

drop policy if exists "ourstore public reads visible products" on public.ourstore_products;
create policy "ourstore public reads visible products" on public.ourstore_products
  for select to anon, authenticated using (visible = true or public.ourstore_is_admin());
drop policy if exists "ourstore admin manages products" on public.ourstore_products;
create policy "ourstore admin manages products" on public.ourstore_products
  for all to authenticated using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

drop policy if exists "ourstore public reads settings" on public.ourstore_settings;
create policy "ourstore public reads settings" on public.ourstore_settings
  for select to anon, authenticated using (true);
drop policy if exists "ourstore admin manages settings" on public.ourstore_settings;
create policy "ourstore admin manages settings" on public.ourstore_settings
  for all to authenticated using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

drop policy if exists "ourstore admin manages orders" on public.ourstore_orders;
create policy "ourstore admin manages orders" on public.ourstore_orders
  for all to authenticated using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

revoke all on public.ourstore_admins, public.ourstore_products, public.ourstore_orders, public.ourstore_settings from anon, authenticated;
grant select (user_id) on public.ourstore_admins to authenticated;
grant select (id,name,description,price,currency,category,image,available,visible,featured,created_at) on public.ourstore_products to anon, authenticated;
grant insert, update, delete on public.ourstore_products to authenticated;
grant select, insert, update, delete on public.ourstore_orders to authenticated;
grant select on public.ourstore_settings to anon, authenticated;
grant insert, update, delete on public.ourstore_settings to authenticated;
grant usage, select on all sequences in schema public to authenticated;

create or replace function public.ourstore_create_order(
  p_product_id bigint, p_customer_name text, p_email text, p_city text, p_payment text
) returns jsonb language plpgsql security definer
set search_path = public, extensions, pg_temp
as $$
declare p public.ourstore_products%rowtype; v_token text; v_ref text; v_id bigint;
begin
  if length(trim(coalesce(p_customer_name,''))) not between 2 and 80
    or length(trim(coalesce(p_email,''))) not between 5 and 254
    or length(trim(coalesce(p_city,''))) not between 2 and 80
    or p_payment not in ('bankcard','credit') then
    raise exception 'Invalid order details';
  end if;
  select * into p from public.ourstore_products where id=p_product_id and visible and available;
  if not found then raise exception 'Product unavailable'; end if;
  v_token := encode(extensions.gen_random_bytes(24),'hex');
  v_ref := 'OS-' || upper(substr(encode(extensions.gen_random_bytes(6),'hex'),1,10));
  insert into public.ourstore_orders(product_id,archive_path,product_name,price,currency,customer,email,city,contact,payment,reference,status,key_hash)
  values(p.id,p.archive,p.name,p.price,p.currency,trim(p_customer_name),trim(p_email),trim(p_city),'—',p_payment,v_ref,'pending',encode(extensions.digest(convert_to(v_token,'UTF8'),'sha256'),'hex'))
  returning id into v_id;
  return jsonb_build_object('id',v_id,'reference',v_ref,'tracking_token',v_token);
end $$;
revoke all on function public.ourstore_create_order(bigint,text,text,text,text) from public;
grant execute on function public.ourstore_create_order(bigint,text,text,text,text) to anon, authenticated;

create or replace function public.ourstore_order_status(p_reference text, p_tracking_token text)
returns table(reference text, product_name text, price bigint, currency text, status text, created_at timestamptz, archive_path text)
language sql stable security definer
set search_path = public, extensions, pg_temp
as $$
  select o.reference,o.product_name,o.price,o.currency,o.status,o.created_at,
         case when o.status in ('paid','delivered') then o.archive_path else null end
  from public.ourstore_orders o
  where o.reference=p_reference
    and o.key_hash=encode(extensions.digest(convert_to(p_tracking_token,'UTF8'),'sha256'),'hex')
  limit 1
$$;
revoke all on function public.ourstore_order_status(text,text) from public;
grant execute on function public.ourstore_order_status(text,text) to anon, authenticated;

create or replace function public.ourstore_can_read_archive(object_name text)
returns boolean language sql stable security definer
set search_path = public, pg_temp
as $$ select exists (select 1 from public.ourstore_orders where archive_path=object_name and status in ('paid','delivered')) $$;
revoke all on function public.ourstore_can_read_archive(text) from public;
grant execute on function public.ourstore_can_read_archive(text) to anon, authenticated;

drop policy if exists "public reads Our Store images" on storage.objects;
create policy "public reads Our Store images" on storage.objects for select to anon, authenticated
  using (bucket_id='ourstore-images');
drop policy if exists "paid buyers and admins read Our Store files" on storage.objects;
create policy "paid buyers and admins read Our Store files" on storage.objects for select to anon, authenticated
  using (bucket_id='ourstore-files' and (public.ourstore_can_read_archive(name) or public.ourstore_is_admin()));
drop policy if exists "admins upload store assets" on storage.objects;
create policy "admins upload store assets" on storage.objects for insert to authenticated
  with check (bucket_id in ('ourstore-images','ourstore-files') and public.ourstore_is_admin());
drop policy if exists "admins update store assets" on storage.objects;
create policy "admins update store assets" on storage.objects for update to authenticated
  using (bucket_id in ('ourstore-images','ourstore-files') and public.ourstore_is_admin())
  with check (bucket_id in ('ourstore-images','ourstore-files') and public.ourstore_is_admin());
drop policy if exists "admins delete store assets" on storage.objects;
create policy "admins delete store assets" on storage.objects for delete to authenticated
  using (bucket_id in ('ourstore-images','ourstore-files') and public.ourstore_is_admin());
