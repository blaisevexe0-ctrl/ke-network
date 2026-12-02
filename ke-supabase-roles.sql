-- K—E Network: roles + RLS starter. Review against your EXISTING schema before running.
-- Uses IF NOT EXISTS so it will not clobber tables you already have.

create table if not exists public.admin_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text not null,
  role text not null check (role in ('super_admin','admin','editor')),
  created_at timestamptz default now()
);
alter table public.admin_roles enable row level security;

create or replace function public.current_role_name() returns text
language sql stable security definer set search_path = public as $$
  select role from public.admin_roles where user_id = auth.uid()
$$;

-- Owner bootstrap: runs once the owner has signed up via Supabase Auth (invite them in the dashboard).
insert into public.admin_roles (user_id, email, role)
select id, email, 'super_admin' from auth.users where email = 'nacorshan@gmail.com'
on conflict (user_id) do update set role = 'super_admin';

-- Only super admins manage roles; the owner row can never be changed or deleted.
create policy "roles read own or super" on public.admin_roles for select
  using (user_id = auth.uid() or public.current_role_name() = 'super_admin');
create policy "roles super write" on public.admin_roles for all
  using (public.current_role_name() = 'super_admin' and email <> 'nacorshan@gmail.com')
  with check (public.current_role_name() = 'super_admin' and email <> 'nacorshan@gmail.com');

-- Example content table (repeat the pattern for projects, announcements, partners, team, events, faq, etc.)
create table if not exists public.websites (
  id uuid primary key default gen_random_uuid(),
  name text not null, description text, url text not null check (url ~* '^https?://'),
  logo_url text, preview_url text, is_official boolean default false, is_featured boolean default false,
  status text not null default 'draft' check (status in ('draft','published','archived')),
  sort_order int default 0, created_at timestamptz default now(), updated_at timestamptz default now()
);
alter table public.websites enable row level security;
create policy "public reads published" on public.websites for select using (status = 'published');
create policy "staff read all" on public.websites for select using (public.current_role_name() is not null);
create policy "staff write" on public.websites for insert with check (public.current_role_name() is not null);
create policy "staff update" on public.websites for update using (public.current_role_name() is not null);
create policy "admins delete" on public.websites for delete using (public.current_role_name() in ('super_admin','admin'));

-- Contact submissions: anyone may insert, only staff may read or manage.
create table if not exists public.contact_submissions (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 120),
  email text not null check (email ~* '^[^@]+@[^@]+\.[^@]+$'),
  subject text not null check (char_length(subject) <= 200),
  message text not null check (char_length(message) <= 5000),
  status text not null default 'new', created_at timestamptz default now()
);
alter table public.contact_submissions enable row level security;
create policy "anyone submits" on public.contact_submissions for insert with check (status = 'new');
create policy "staff manage" on public.contact_submissions for all
  using (public.current_role_name() is not null) with check (public.current_role_name() is not null);
