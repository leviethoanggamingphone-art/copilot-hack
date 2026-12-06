create table if not exists public.sales_admin_emails (
  email text primary key check (email = lower(email)),
  enabled boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.sales_months (
  month_key text primary key check (month_key ~ '^\d{4}-(0[1-9]|1[0-2])$'),
  data jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.public_inventory (
  month_key text not null check (month_key ~ '^\d{4}-(0[1-9]|1[0-2])$'),
  product_id text not null,
  code text not null default '',
  name text not null default '',
  configuration text not null default '',
  description text not null default '',
  condition text not null default '',
  price bigint not null default 0,
  media jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (month_key, product_id)
);

alter table public.sales_admin_emails enable row level security;
alter table public.sales_months enable row level security;
alter table public.public_inventory enable row level security;

create or replace function public.is_sales_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.sales_admin_emails
    where email = lower(auth.jwt() ->> 'email')
      and enabled
  );
$$;

revoke all on function public.is_sales_admin() from public;
grant execute on function public.is_sales_admin() to authenticated;

drop policy if exists "Admins can read own admin entry" on public.sales_admin_emails;
create policy "Admins can read own admin entry"
  on public.sales_admin_emails for select to authenticated
  using (email = lower(auth.jwt() ->> 'email'));

drop policy if exists "Admins manage sales months" on public.sales_months;
create policy "Admins manage sales months"
  on public.sales_months for all to authenticated
  using (public.is_sales_admin())
  with check (public.is_sales_admin());

drop policy if exists "Public can read published inventory" on public.public_inventory;
create policy "Public can read published inventory"
  on public.public_inventory for select to anon, authenticated
  using (true);

drop policy if exists "Admins manage published inventory" on public.public_inventory;
create policy "Admins manage published inventory"
  on public.public_inventory for all to authenticated
  using (public.is_sales_admin())
  with check (public.is_sales_admin());

revoke all on public.sales_admin_emails from anon, authenticated;
revoke all on public.sales_months from anon, authenticated;
revoke all on public.public_inventory from anon, authenticated;
grant select on public.sales_admin_emails to authenticated;
grant select, insert, update, delete on public.sales_months to authenticated;
grant select on public.public_inventory to anon, authenticated;
grant insert, update, delete on public.public_inventory to authenticated;

-- Add the store owner and each level-1 administrator to this allowlist:
-- insert into public.sales_admin_emails(email) values (lower('admin@example.com'))
-- on conflict (email) do update set enabled = true;

insert into storage.buckets (id, name, public)
values ('sales-media', 'sales-media', false),
       ('catalog-media', 'catalog-media', true)
on conflict (id) do update set public = excluded.public;

drop policy if exists "Admins read private sales media" on storage.objects;
create policy "Admins read private sales media"
  on storage.objects for select to authenticated
  using (bucket_id = 'sales-media' and public.is_sales_admin());

drop policy if exists "Admins upload private sales media" on storage.objects;
create policy "Admins upload private sales media"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'sales-media' and public.is_sales_admin());

drop policy if exists "Admins update private sales media" on storage.objects;
create policy "Admins update private sales media"
  on storage.objects for update to authenticated
  using (bucket_id = 'sales-media' and public.is_sales_admin())
  with check (bucket_id = 'sales-media' and public.is_sales_admin());

drop policy if exists "Admins delete private sales media" on storage.objects;
create policy "Admins delete private sales media"
  on storage.objects for delete to authenticated
  using (bucket_id = 'sales-media' and public.is_sales_admin());

drop policy if exists "Public read catalog media" on storage.objects;
create policy "Public read catalog media"
  on storage.objects for select to anon, authenticated
  using (bucket_id = 'catalog-media');

drop policy if exists "Admins upload catalog media" on storage.objects;
create policy "Admins upload catalog media"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'catalog-media' and public.is_sales_admin());

drop policy if exists "Admins update catalog media" on storage.objects;
create policy "Admins update catalog media"
  on storage.objects for update to authenticated
  using (bucket_id = 'catalog-media' and public.is_sales_admin())
  with check (bucket_id = 'catalog-media' and public.is_sales_admin());

drop policy if exists "Admins delete catalog media" on storage.objects;
create policy "Admins delete catalog media"
  on storage.objects for delete to authenticated
  using (bucket_id = 'catalog-media' and public.is_sales_admin());

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime'
        and schemaname = 'public'
        and tablename = 'sales_months'
    ) then
      alter publication supabase_realtime add table public.sales_months;
    end if;
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime'
        and schemaname = 'public'
        and tablename = 'public_inventory'
    ) then
      alter publication supabase_realtime add table public.public_inventory;
    end if;
  end if;
end
$$;
