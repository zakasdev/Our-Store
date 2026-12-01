-- Our Store Supabase setup
-- Run once in Supabase Dashboard > SQL Editor.
-- After creating your admin account in Authentication > Users, replace the UUID below and run the final INSERT.

create extension if not exists pgcrypto;

create table if not exists public.ourstore_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create or replace function public.ourstore_is_admin()
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$ select exists (select 1 from public.ourstore_admins where user_id = auth.uid()) $$;

revoke all on function public.ourstore_is_admin() from public;
grant execute on function public.ourstore_is_admin() to anon, authenticated;

create table if not exists public.ourstore_products (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 120),
  description text not null default '',
  price text not null check (length(price) between 1 and 80),
  currency text not null default '' check (length(currency) between 0 and 12),
  category text not null check (category in ('MTA:SA Scripts','FiveM Scripts','Server Backups','Designs','Other Digital Products')),
  image_path text,
  file_path text,
  available boolean not null default true,
  visible boolean not null default true,
  featured boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.ourstore_orders (
  id uuid primary key default gen_random_uuid(),
  reference text not null unique,
  tracking_hash text not null,
  product_id uuid references public.ourstore_products(id) on delete set null,
  product_name text not null,
  amount text not null check (length(amount) between 1 and 80),
  currency text not null,
  customer_name text not null,
  email text not null,
  city text not null,
  payment_method text not null check (payment_method in ('bankcard','credit','cashplus')),
  status text not null default 'pending' check (status in ('pending','paid','delivered','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.ourstore_products drop constraint if exists ourstore_products_price_check;
alter table public.ourstore_products alter column price type text using price::text;
alter table public.ourstore_products drop constraint if exists ourstore_products_price_length;
alter table public.ourstore_products add constraint ourstore_products_price_length check (length(price) between 1 and 80);
alter table public.ourstore_orders drop constraint if exists ourstore_orders_amount_check;
alter table public.ourstore_orders alter column amount type text using amount::text;
alter table public.ourstore_orders drop constraint if exists ourstore_orders_amount_length;
alter table public.ourstore_orders add constraint ourstore_orders_amount_length check (length(amount) between 1 and 80);

alter table public.ourstore_products alter column currency set default '';
alter table public.ourstore_orders alter column currency set default '';
update public.ourstore_products set currency='' where currency='DH';
update public.ourstore_orders set currency='' where currency='DH';

alter table public.ourstore_admins enable row level security;
alter table public.ourstore_products enable row level security;
alter table public.ourstore_orders enable row level security;

-- No client can read or change the administrator list.
 drop policy if exists "admins private" on public.ourstore_admins;
 create policy "admins private" on public.ourstore_admins for all to authenticated
   using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

 drop policy if exists "public sees visible products" on public.ourstore_products;
 create policy "public sees visible products" on public.ourstore_products for select to anon, authenticated
   using (visible = true);
 drop policy if exists "admins manage products" on public.ourstore_products;
 create policy "admins manage products" on public.ourstore_products for all to authenticated
   using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

 drop policy if exists "admins manage orders" on public.ourstore_orders;
 create policy "admins manage orders" on public.ourstore_orders for all to authenticated
   using (public.ourstore_is_admin()) with check (public.ourstore_is_admin());

revoke all on public.ourstore_admins, public.ourstore_products, public.ourstore_orders from anon, authenticated;
grant select on public.ourstore_products to anon, authenticated;
grant select, insert, update, delete on public.ourstore_products to authenticated;
grant select, update on public.ourstore_orders to authenticated;

-- Public order creation is only through this validated function. It returns a one-time tracking token;
-- keep that token private and do not put it in a public page URL.
create or replace function public.ourstore_create_order(
  p_product_id uuid, p_customer_name text, p_email text, p_city text, p_payment_method text
) returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare p public.ourstore_products%rowtype; v_token text; v_ref text;
begin
  if length(trim(coalesce(p_customer_name,''))) not between 2 and 80
    or length(trim(coalesce(p_email,''))) not between 5 and 254
    or length(trim(coalesce(p_city,''))) not between 2 and 80
    or p_payment_method not in ('bankcard','credit','cashplus') then
    raise exception 'Invalid order details';
  end if;
  select * into p from public.ourstore_products where id=p_product_id and visible and available;
  if not found then raise exception 'Product unavailable'; end if;
  v_token := encode(gen_random_bytes(24),'hex');
  v_ref := 'OS-' || upper(substr(encode(gen_random_bytes(6),'hex'),1,10));
  insert into public.ourstore_orders(reference,tracking_hash,product_id,product_name,amount,currency,customer_name,email,city,payment_method)
  values(v_ref, crypt(v_token, gen_salt('bf')), p.id,p.name,p.price,p.currency,trim(p_customer_name),trim(p_email),trim(p_city),p_payment_method);
  return jsonb_build_object('reference',v_ref,'tracking_token',v_token);
end $$;
revoke all on function public.ourstore_create_order(uuid,text,text,text,text) from public;
grant execute on function public.ourstore_create_order(uuid,text,text,text,text) to anon, authenticated;

create or replace function public.ourstore_order_status(p_reference text, p_tracking_token text)
returns table(reference text, product_name text, amount text, currency text, status text, created_at timestamptz)
language sql stable security definer
set search_path = public, pg_temp
as $$
  select o.reference,o.product_name,o.amount,o.currency,o.status,o.created_at
  from public.ourstore_orders o
  where o.reference = p_reference and o.tracking_hash = crypt(p_tracking_token,o.tracking_hash)
  limit 1
$$;
revoke all on function public.ourstore_order_status(text,text) from public;
grant execute on function public.ourstore_order_status(text,text) to anon, authenticated;

-- Storage buckets: images are public; ZIP product files remain private.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values ('ourstore-images','ourstore-images',true,5242880,array['image/png','image/jpeg','image/webp']),
       ('ourstore-files','ourstore-files',false,104857600,array['application/zip','application/x-zip-compressed'])
on conflict (id) do nothing;

drop policy if exists "public reads store images" on storage.objects;
create policy "public reads store images" on storage.objects for select to anon, authenticated
  using (bucket_id='ourstore-images');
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

-- After making an admin user in Authentication > Users, run this once with that user's UUID:
-- insert into public.ourstore_admins(user_id) values ('PASTE-AUTH-USER-UUID-HERE');
