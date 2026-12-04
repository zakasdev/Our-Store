-- Run this once in Supabase SQL Editor after the existing Our Store setup.
-- This is a safe upgrade: it preserves products, orders, and admin accounts.

-- Accept free orders alongside the existing payment methods.
do $$
declare c record;
begin
  for c in
    select conname from pg_constraint
    where conrelid = 'public.ourstore_orders'::regclass
      and contype = 'c'
      and pg_get_constraintdef(oid) ilike '%payment%'
  loop
    execute format('alter table public.ourstore_orders drop constraint %I', c.conname);
  end loop;
end $$;

alter table public.ourstore_orders
  add constraint ourstore_orders_payment_check
  check (payment in ('bankcard', 'credit', 'free'));

-- A free item is marked as paid immediately so the existing secure download
-- rules can issue a short-lived link. Paid items stay pending for admin review.
create or replace function public.ourstore_create_order(
  p_product_id bigint, p_customer_name text, p_email text, p_city text, p_payment text
) returns jsonb language plpgsql security definer
set search_path = public, extensions, pg_temp
as $$
declare
  p public.ourstore_products%rowtype;
  v_token text;
  v_ref text;
  v_id bigint;
  v_payment text;
  v_status text;
begin
  if length(trim(coalesce(p_customer_name,''))) not between 2 and 80
    or length(trim(coalesce(p_email,''))) not between 5 and 254
    or length(trim(coalesce(p_city,''))) not between 2 and 80
    or coalesce(p_payment,'') not in ('bankcard','credit','free') then
    raise exception 'Invalid order details';
  end if;

  select * into p from public.ourstore_products
  where id = p_product_id and visible and available;
  if not found then raise exception 'Product unavailable'; end if;
  if p.price < 0 then raise exception 'Invalid product price'; end if;

  if p.price = 0 then
    if p_payment <> 'free' then raise exception 'Free products must use free checkout'; end if;
    v_payment := 'free';
    v_status := 'paid';
  else
    if p_payment = 'free' then raise exception 'This product requires payment'; end if;
    v_payment := p_payment;
    v_status := 'pending';
  end if;

  v_token := encode(extensions.gen_random_bytes(24),'hex');
  v_ref := 'OS-' || upper(substr(encode(extensions.gen_random_bytes(6),'hex'),1,10));
  insert into public.ourstore_orders(
    product_id,archive_path,product_name,price,currency,customer,email,city,contact,
    payment,reference,status,key_hash
  ) values (
    p.id,p.archive,p.name,p.price,p.currency,trim(p_customer_name),trim(p_email),
    trim(p_city),'—',v_payment,v_ref,v_status,
    encode(extensions.digest(convert_to(v_token,'UTF8'),'sha256'),'hex')
  ) returning id into v_id;

  return jsonb_build_object('id',v_id,'reference',v_ref,'tracking_token',v_token);
end $$;
revoke all on function public.ourstore_create_order(bigint,text,text,text,text) from public;
grant execute on function public.ourstore_create_order(bigint,text,text,text,text) to anon, authenticated;

-- Permit ZIP and RAR file types in the existing private product bucket.
-- The current per-bucket file size limit is left as-is.
update storage.buckets
set allowed_mime_types = array[
  'application/zip', 'application/x-zip-compressed',
  'application/vnd.rar', 'application/x-rar-compressed', 'application/x-rar'
]
where id = 'ourstore-files';
