-- Sentinel seed data (run 4/4).

insert into public.websites (name, slug, domain)
values ('MiniShop', 'minishop', 'minishop-indol.vercel.app')
on conflict (slug) do update set domain = excluded.domain, name = excluded.name;

-- Optional, requires the pg_cron extension (Database → Extensions → pg_cron):
-- select cron.schedule('sentinel-retention', '15 3 * * *', $$select public.purge_old_telemetry(30)$$);
