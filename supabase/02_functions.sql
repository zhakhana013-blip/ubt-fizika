-- ===== helpers =====
create or replace function public._new_code() returns text language plpgsql security definer set search_path=public,extensions as $$
declare a text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; c text; i int;
begin
  loop
    c := '';
    for i in 1..6 loop c := c || substr(a, 1 + (get_byte(gen_random_bytes(1),0) % 32), 1); end loop;
    exit when not exists(select 1 from students where code=c);
  end loop;
  return c;
end $$;

create or replace function public._admin(p_token text) returns void language plpgsql security definer set search_path=public as $$
begin
  if p_token is null or not exists(select 1 from sessions where token=p_token and role='admin' and expires_at>now()) then
    raise exception 'AUTH: Әкімші сессиясы аяқталды. Қайта кіріңіз.' using errcode='28000';
  end if;
end $$;

create or replace function public._student(p_token text) returns uuid language plpgsql security definer set search_path=public as $$
declare sid uuid;
begin
  select student_id into sid from sessions where token=p_token and role='student' and expires_at>now();
  if sid is null then raise exception 'AUTH: Сессия аяқталды. Қайта кіріңіз.' using errcode='28000'; end if;
  return sid;
end $$;

-- grade an attempt (idempotent)
create or replace function public._grade(p_attempt uuid) returns void language plpgsql security definer set search_path=public as $$
declare a attempts; q record; det jsonb := '{}'; sc numeric := 0; mx numeric := 0; cc int := 0; tot int := 0; ans int;
begin
  select * into a from attempts where id=p_attempt for update;
  if a.status='finished' then return; end if;
  for q in select * from questions where id = any(a.q_order) loop
    tot := tot+1; mx := mx + q.points;
    ans := nullif(a.answers->>q.id::text,'')::int;
    if ans is not null and ans = q.correct then cc := cc+1; sc := sc + q.points; end if;
    det := det || jsonb_build_object(q.id::text, jsonb_build_object('a',ans,'k',q.correct,'c',(ans is not null and ans=q.correct),'l',q.level,'t',q.topic,'p',q.points));
  end loop;
  update attempts set status='finished', finished_at=least(now(), deadline + interval '15 seconds'), score=sc, max_score=mx, correct_count=cc, total=tot, detail=det where id=p_attempt;
end $$;

create or replace function public._close_expired(p_student uuid) returns void language plpgsql security definer set search_path=public as $$
declare r record;
begin
  for r in select id from attempts where status='active' and deadline + interval '3 minutes' < now() and (p_student is null or student_id=p_student) loop
    perform _grade(r.id);
  end loop;
end $$;

-- ranking for a class; p_days null = all time
create or replace function public._ranking(p_class uuid, p_days int default null) returns jsonb language sql security definer set search_path=public as $$
with best as (
  select distinct on (a.student_id, a.test_id) a.student_id, a.test_id, a.score, a.max_score,
    case when a.max_score>0 then 100.0*a.score/a.max_score else 0 end pct,
    extract(epoch from a.finished_at - a.started_at) secs, a.finished_at, a.detail
  from attempts a join students s on s.id=a.student_id
  where a.status='finished' and s.class_id=p_class and (p_days is null or a.finished_at > now() - make_interval(days=>p_days))
  order by a.student_id, a.test_id, a.score desc, a.finished_at
), allatt as (
  select a.student_id, count(*) n, min(a.finished_at) first_at
  from attempts a join students s on s.id=a.student_id
  where a.status='finished' and s.class_id=p_class and (p_days is null or a.finished_at > now() - make_interval(days=>p_days))
  group by a.student_id
), lvl as (
  select b.student_id, sum(case when (d.value->>'c')::boolean then 1 else 0 end)::numeric / nullif(count(*),0) * 100 apct
  from best b, jsonb_each(b.detail) d where d.value->>'l'='A' group by b.student_id
), prog as (
  select student_id, (array_agg(pct order by finished_at desc))[1] - (array_agg(pct order by finished_at asc))[1] gain, count(*) k
  from best group by student_id
), ontime as (
  select a.student_id, avg(case when t.ends_at is null or a.finished_at<=t.ends_at then 100 else 0 end) ot
  from attempts a join tests t on t.id=a.test_id join students s on s.id=a.student_id
  where a.status='finished' and s.class_id=p_class group by a.student_id
), agg as (
  select s.id student_id, s.full_name,
    coalesce(round(avg(b.pct)::numeric,1),0) avg_pct,
    coalesce(sum(b.score),0) total_score,
    count(b.test_id) tests_done,
    coalesce(max(al.n),0) attempts,
    round(avg(b.secs)::numeric) avg_secs,
    round(max(l.apct),1) a_pct,
    round(max(case when p.k>1 then p.gain end)::numeric,1) gain,
    round(max(o.ot)::numeric) ontime
  from students s
  left join best b on b.student_id=s.id
  left join allatt al on al.student_id=s.id
  left join lvl l on l.student_id=s.id
  left join prog p on p.student_id=s.id
  left join ontime o on o.student_id=s.id
  where s.class_id=p_class
  group by s.id, s.full_name
), ranked as (
  select agg.*, case when tests_done>0 then rank() over (order by (tests_done>0) desc, avg_pct desc, total_score desc) end rnk from agg
), awards as (
  select
    (select student_id from ranked where tests_done>0 order by avg_pct desc, total_score desc limit 1) gold,
    (select student_id from ranked where tests_done>0 and avg_pct>=60 order by avg_secs asc nulls last limit 1) fast,
    (select student_id from ranked where a_pct is not null order by a_pct desc, avg_pct desc limit 1) formula,
    (select student_id from ranked where gain>0 order by gain desc limit 1) progress,
    (select student_id from ranked where attempts>0 order by attempts desc, avg_pct desc limit 1) active
)
select coalesce(jsonb_agg(jsonb_build_object(
  'student_id', r.student_id, 'name', r.full_name, 'rank', r.rnk, 'avg_pct', r.avg_pct, 'total_score', r.total_score,
  'tests_done', r.tests_done, 'attempts', r.attempts, 'avg_secs', r.avg_secs, 'a_pct', r.a_pct, 'gain', r.gain, 'ontime', r.ontime,
  'badges', to_jsonb(array_remove(array[
     case when r.student_id=w.gold then 'gold' end,
     case when r.student_id=w.fast then 'fast' end,
     case when r.student_id=w.formula then 'formula' end,
     case when r.student_id=w.progress then 'progress' end,
     case when r.student_id=w.active then 'active' end], null))
) order by r.rnk nulls last, r.full_name), '[]'::jsonb)
from ranked r cross join awards w;
$$;

-- ===== public =====
create or replace function public.public_info() returns jsonb language sql security definer set search_path=public as $$
select jsonb_build_object(
  'site_title', s.site_title, 'teacher_name', s.teacher_name, 'teacher_subtitle', s.teacher_subtitle, 'photo', s.photo,
  'classes', (select coalesce(jsonb_agg(jsonb_build_object('id',c.id,'name',c.name) order by c.name),'[]') from classes c),
  'stats', jsonb_build_object('students',(select count(*) from students),'tests',(select count(*) from tests where is_published),'attempts',(select count(*) from attempts where status='finished'))
) from settings s where id=1;
$$;

create or replace function public.class_students(p_class uuid) returns jsonb language sql security definer set search_path=public as $$
select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',full_name) order by sort, full_name),'[]') from students where class_id=p_class;
$$;

create or replace function public.student_login(p_student uuid, p_code text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s students; tok text;
begin
  select * into s from students where id=p_student for update;
  if s.id is null then raise exception 'Оқушы табылмады.'; end if;
  if s.locked_until is not null and s.locked_until>now() then
    return jsonb_build_object('error','Қате код тым көп енгізілді. '||ceil(extract(epoch from s.locked_until-now())/60)||' минуттан кейін қайталаңыз.');
  end if;
  if upper(trim(coalesce(p_code,''))) <> s.code then
    update students set locked_until = case when failed+1>=5 then now()+interval '5 minutes' end,
      failed = case when failed+1>=5 then 0 else failed+1 end where id=s.id;
    return jsonb_build_object('error','Код қате. Мұғаліміңізден алған жеке кодты тексеріңіз.');
  end if;
  update students set failed=0, locked_until=null where id=s.id;
  delete from sessions where expires_at<now();
  tok := encode(gen_random_bytes(24),'hex');
  insert into sessions(token,role,student_id,expires_at) values(tok,'student',s.id,now()+interval '12 hours');
  return jsonb_build_object('token',tok,'name',s.full_name);
end $$;

create or replace function public.admin_login(p_password text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare st settings; tok text;
begin
  select * into st from settings where id=1 for update;
  if st.admin_locked_until is not null and st.admin_locked_until>now() then
    return jsonb_build_object('error','Қате құпиясөз тым көп енгізілді. Бірнеше минуттан кейін қайталаңыз.');
  end if;
  if st.admin_hash is null or crypt(coalesce(p_password,''), st.admin_hash) <> st.admin_hash then
    update settings set admin_failed = case when admin_failed+1>=5 then 0 else admin_failed+1 end,
      admin_locked_until = case when admin_failed+1>=5 then now()+interval '10 minutes' end where id=1;
    return jsonb_build_object('error','Құпиясөз қате.');
  end if;
  update settings set admin_failed=0, admin_locked_until=null where id=1;
  tok := encode(gen_random_bytes(32),'hex');
  insert into sessions(token,role,expires_at) values(tok,'admin',now()+interval '7 days');
  return jsonb_build_object('token',tok);
end $$;

create or replace function public.logout(p_token text) returns void language sql security definer set search_path=public as $$
delete from sessions where token=p_token;
$$;

-- ===== student =====
create or replace function public._available(p_test tests, p_student uuid) returns boolean language sql security definer set search_path=public as $$
select p_test.is_published
  and (p_test.assign_mode='class' and (p_test.class_id is null or p_test.class_id=(select class_id from students where id=p_student))
       or p_test.assign_mode='selected' and exists(select 1 from test_assignees where test_id=p_test.id and student_id=p_student));
$$;

create or replace function public.st_dashboard(p_token text) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; s students; cls classes; rk jsonb; me jsonb; res jsonb; pub boolean;
begin
  sid := _student(p_token);
  perform _close_expired(sid);
  select * into s from students where id=sid;
  select * into cls from classes where id=s.class_id;
  select ranking_public into pub from settings where id=1;
  rk := _ranking(s.class_id);
  select e into me from jsonb_array_elements(rk) e where e->>'student_id'=sid::text;
  res := jsonb_build_object(
    'me', jsonb_build_object('name',s.full_name,'class',cls.name,'subject',cls.subject),
    'stats', me - 'student_id',
    'class_size', (select count(*) from students where class_id=s.class_id),
    'ranking_public', pub,
    'ranking', case when pub then (select jsonb_agg((e - 'student_id') || jsonb_build_object('me', e->>'student_id'=sid::text)) from jsonb_array_elements(rk) e) end,
    'weekly', case when pub then (select jsonb_agg((e - 'student_id') || jsonb_build_object('me', e->>'student_id'=sid::text)) from jsonb_array_elements(_ranking(s.class_id,7)) e) end,
    'tests', (select coalesce(jsonb_agg(jsonb_build_object(
        'id',t.id,'title',t.title,'description',t.description,'topics',t.topics,'duration_min',t.duration_min,
        'starts_at',t.starts_at,'ends_at',t.ends_at,
        'used',(select count(*) from attempts a where a.test_id=t.id and a.student_id=sid),
        'allowed', t.max_attempts + coalesce((select n from extra_attempts x where x.test_id=t.id and x.student_id=sid),0),
        'active', (select a.id from attempts a where a.test_id=t.id and a.student_id=sid and a.status='active' limit 1),
        'open', (t.starts_at is null or t.starts_at<=now()) and (t.ends_at is null or t.ends_at>now())
      ) order by t.created_at desc),'[]') from tests t where _available(t, sid)),
    'history', (select coalesce(jsonb_agg(jsonb_build_object(
        'id',a.id,'test',t.title,'score',a.score,'max',a.max_score,'correct',a.correct_count,'total',a.total,
        'pct', case when a.max_score>0 then round(100*a.score/a.max_score,1) else 0 end,
        'finished_at',a.finished_at,'review',t.allow_review) order by a.finished_at),'[]')
      from attempts a join tests t on t.id=a.test_id where a.student_id=sid and a.status='finished')
  );
  return res;
end $$;

create or replace function public._attempt_payload(p_attempt uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare a attempts; t tests;
begin
  select * into a from attempts where id=p_attempt;
  select * into t from tests where id=a.test_id;
  return jsonb_build_object('attempt_id',a.id,'title',t.title,'variant',a.variant,'deadline',a.deadline,'server_now',now(),
    'answers',a.answers,'status',a.status,
    'questions',(select jsonb_agg(jsonb_build_object('id',q.id,'topic',q.topic,'level',q.level,'body',q.body,'image',q.image,
        'options',(select jsonb_agg(jsonb_build_object('i',(o.v)::int,'t',q.options->>((o.v)::int)) order by o.n)
                   from jsonb_array_elements_text(coalesce(a.opt_orders->q.id::text,'[0,1,2,3]'::jsonb)) with ordinality o(v,n))
      ) order by u.n)
      from unnest(a.q_order) with ordinality u(qid,n) join questions q on q.id=u.qid));
end $$;

create or replace function public.st_start(p_token text, p_test uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; t tests; a attempts; used int; allowed int; v smallint; pos int; qord uuid[]; oo jsonb := '{}'; q record; nid uuid; cnt1 int; cnt2 int;
begin
  sid := _student(p_token);
  perform _close_expired(sid);
  select * into t from tests where id=p_test;
  if t.id is null or not _available(t, sid) then raise exception 'Бұл тест сізге қолжетімсіз.'; end if;
  select * into a from attempts where test_id=p_test and student_id=sid and status='active' limit 1;
  if a.id is not null then return _attempt_payload(a.id); end if;
  if t.starts_at is not null and t.starts_at>now() then raise exception 'Тест әлі басталған жоқ.'; end if;
  if t.ends_at is not null and t.ends_at<=now() then raise exception 'Тесттің уақыты аяқталды.'; end if;
  select count(*) into used from attempts where test_id=p_test and student_id=sid;
  allowed := t.max_attempts + coalesce((select n from extra_attempts where test_id=p_test and student_id=sid),0);
  if used >= allowed then raise exception 'Сіз бұл тестті тапсырдыңыз. Қайта тапсыру үшін мұғалімнің рұқсаты керек.'; end if;
  select count(*) filter (where variant=1), count(*) filter (where variant=2) into cnt1, cnt2 from questions where test_id=p_test;
  if t.variant_mode='1' then v:=1; elsif t.variant_mode='2' then v:=2;
  elsif t.variant_mode='random' then v := 1 + floor(random()*2)::int;
  else
    select n into pos from (select id, row_number() over (order by sort, full_name) n from students where class_id=(select class_id from students where id=sid)) x where id=sid;
    v := case when coalesce(pos,1) % 2 = 1 then 1 else 2 end;
  end if;
  if v=1 and cnt1=0 then v:=2; elsif v=2 and cnt2=0 then v:=1; end if;
  if cnt1+cnt2=0 then raise exception 'Тестте сұрақтар жоқ.'; end if;
  select array_agg(id order by case when t.shuffle_questions then random() else 0 end, case level when 'A' then 1 when 'B' then 2 else 3 end, questions.ord) into qord
    from questions where test_id=p_test and variant=v;
  if t.shuffle_options then
    for q in select id from questions where test_id=p_test and variant=v loop
      oo := oo || jsonb_build_object(q.id::text, (select jsonb_agg(x order by random()) from generate_series(0,3) x));
    end loop;
  end if;
  insert into attempts(test_id,student_id,variant,q_order,opt_orders,deadline)
    values(p_test,sid,v,qord,oo, case when t.ends_at is not null then least(now()+make_interval(mins=>t.duration_min), t.ends_at) else now()+make_interval(mins=>t.duration_min) end)
    returning id into nid;
  return _attempt_payload(nid);
end $$;

create or replace function public._merge_answers(p_attempt uuid, p_answers jsonb) returns void language plpgsql security definer set search_path=public as $$
declare a attempts; clean jsonb := '{}'; k text; v text;
begin
  select * into a from attempts where id=p_attempt;
  for k, v in select key, value #>> '{}' from jsonb_each(coalesce(p_answers,'{}')) loop
    if k ~ '^[0-9a-f-]{36}$' and k::uuid = any(a.q_order) and v ~ '^[0-3]$' then clean := clean || jsonb_build_object(k, v::int); end if;
  end loop;
  update attempts set answers = answers || clean, last_saved_at=now() where id=p_attempt;
end $$;

create or replace function public.st_save(p_token text, p_attempt uuid, p_answers jsonb) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; a attempts;
begin
  sid := _student(p_token);
  select * into a from attempts where id=p_attempt and student_id=sid for update;
  if a.id is null then raise exception 'Әрекет табылмады.'; end if;
  if a.status<>'active' then return jsonb_build_object('ok',false,'status',a.status); end if;
  if now() > a.deadline + interval '15 seconds' then return jsonb_build_object('ok',false,'status','late'); end if;
  perform _merge_answers(a.id, p_answers);
  return jsonb_build_object('ok',true,'saved_at',now());
end $$;

create or replace function public.st_attempt(p_token text, p_attempt uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; a attempts;
begin
  sid := _student(p_token);
  perform _close_expired(sid);
  select * into a from attempts where id=p_attempt and student_id=sid;
  if a.id is null then raise exception 'Әрекет табылмады.'; end if;
  if a.status<>'active' then return jsonb_build_object('status',a.status,'attempt_id',a.id); end if;
  return _attempt_payload(a.id);
end $$;

create or replace function public.st_result(p_token text, p_attempt uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; a attempts; t tests; res jsonb;
begin
  sid := _student(p_token);
  select * into a from attempts where id=p_attempt and student_id=sid;
  if a.id is null then raise exception 'Нәтиже табылмады.'; end if;
  if a.status<>'finished' then raise exception 'Тест әлі аяқталған жоқ.'; end if;
  select * into t from tests where id=a.test_id;
  res := jsonb_build_object('title',t.title,'score',a.score,'max',a.max_score,'correct',a.correct_count,'total',a.total,
    'answered',(select count(*) from jsonb_each(a.detail) d where d.value->>'a' is not null),
    'pct', case when a.max_score>0 then round(100*a.score/a.max_score,1) else 0 end,
    'secs', round(extract(epoch from a.finished_at-a.started_at)),
    'by_topic',(select jsonb_object_agg(tp, jsonb_build_object('c',c,'n',n)) from (select d.value->>'t' tp, sum(((d.value->>'c')::boolean)::int) c, count(*) n from jsonb_each(a.detail) d group by 1) x),
    'by_level',(select jsonb_object_agg(lv, jsonb_build_object('c',c,'n',n)) from (select d.value->>'l' lv, sum(((d.value->>'c')::boolean)::int) c, count(*) n from jsonb_each(a.detail) d group by 1) x),
    'review', t.allow_review);
  if t.allow_review then
    res := res || jsonb_build_object('items',(select jsonb_agg(jsonb_build_object('body',q.body,'image',q.image,'options',q.options,'level',q.level,'topic',q.topic,
       'answer',(a.detail->q.id::text->>'a')::int,'correct',(a.detail->q.id::text->>'k')::int,'solution',q.solution,'formulas',q.formulas) order by u.n)
       from unnest(a.q_order) with ordinality u(qid,n) join questions q on q.id=u.qid));
  end if;
  return res;
end $$;

create or replace function public.st_finish(p_token text, p_attempt uuid, p_answers jsonb) returns jsonb language plpgsql security definer set search_path=public as $$
declare sid uuid; a attempts;
begin
  sid := _student(p_token);
  select * into a from attempts where id=p_attempt and student_id=sid;
  if a.id is null then raise exception 'Әрекет табылмады.'; end if;
  if a.status='active' then
    if now() <= a.deadline + interval '3 minutes' then perform _merge_answers(a.id, p_answers); end if;
    perform _grade(p_attempt);
  end if;
  return st_result(p_token, p_attempt);
end $$;

-- ===== admin =====
create or replace function public.ad_overview(p_token text) returns jsonb language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  perform _close_expired(null);
  return jsonb_build_object(
    'settings',(select to_jsonb(s) - 'admin_hash' - 'admin_failed' - 'admin_locked_until' from settings s where id=1),
    'classes',(select coalesce(jsonb_agg(to_jsonb(c) order by c.name),'[]') from classes c),
    'students',(select coalesce(jsonb_agg(jsonb_build_object('id',s.id,'class_id',s.class_id,'full_name',s.full_name,'code',s.code,'sort',s.sort,
        'locked', s.locked_until>now()) order by s.sort, s.full_name),'[]') from students s),
    'tests',(select coalesce(jsonb_agg(to_jsonb(t) || jsonb_build_object(
        'q1',(select count(*) from questions where test_id=t.id and variant=1),
        'q2',(select count(*) from questions where test_id=t.id and variant=2),
        'done',(select count(*) from attempts where test_id=t.id and status='finished'),
        'active',(select count(*) from attempts where test_id=t.id and status='active'),
        'assignees',(select coalesce(jsonb_agg(student_id),'[]') from test_assignees where test_id=t.id)) order by t.created_at desc),'[]') from tests t),
    'attempts',(select coalesce(jsonb_agg(jsonb_build_object('id',a.id,'test_id',a.test_id,'student_id',a.student_id,'variant',a.variant,'status',a.status,
        'score',a.score,'max',a.max_score,'correct',a.correct_count,'total',a.total,'started_at',a.started_at,'finished_at',a.finished_at,
        'pct', case when a.max_score>0 then round(100*a.score/a.max_score,1) end) order by a.started_at),'[]') from attempts a)
  );
end $$;

create or replace function public.ad_ranking(p_token text, p_class uuid, p_days int default null) returns jsonb language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); return _ranking(p_class, p_days); end $$;

create or replace function public.ad_save_settings(p_token text, p jsonb) returns void language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  update settings set
    teacher_name = coalesce(nullif(trim(p->>'teacher_name'),''), teacher_name),
    teacher_subtitle = coalesce(nullif(trim(p->>'teacher_subtitle'),''), teacher_subtitle),
    photo = case when p ? 'photo' then nullif(p->>'photo','') else photo end,
    ranking_public = coalesce((p->>'ranking_public')::boolean, ranking_public),
    updated_at = now() where id=1;
end $$;

create or replace function public.ad_change_password(p_token text, p_old text, p_new text) returns void language plpgsql security definer set search_path=public,extensions as $$
declare h text;
begin
  perform _admin(p_token);
  select admin_hash into h from settings where id=1;
  if crypt(coalesce(p_old,''), h) <> h then raise exception 'Ескі құпиясөз қате.'; end if;
  if length(coalesce(p_new,'')) < 8 then raise exception 'Жаңа құпиясөз кемінде 8 таңбадан тұруы керек.'; end if;
  update settings set admin_hash = crypt(p_new, gen_salt('bf')) where id=1;
  delete from sessions where role='admin' and token<>p_token;
end $$;

create or replace function public.ad_class_save(p_token text, p_id uuid, p_name text, p_section text default null) returns uuid language plpgsql security definer set search_path=public as $$
declare nid uuid;
begin
  perform _admin(p_token);
  if coalesce(trim(p_name),'')='' then raise exception 'Сынып атауын енгізіңіз.'; end if;
  if p_id is null then insert into classes(name, section) values(trim(p_name), p_section) returning id into nid;
  else update classes set name=trim(p_name), section=p_section where id=p_id returning id into nid; end if;
  return nid;
exception when unique_violation then raise exception 'Мұндай сынып бар.';
end $$;

create or replace function public.ad_class_delete(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from classes where id=p_id; end $$;

create or replace function public.ad_student_save(p_token text, p_id uuid, p_class uuid, p_name text) returns jsonb language plpgsql security definer set search_path=public as $$
declare r students;
begin
  perform _admin(p_token);
  if coalesce(trim(p_name),'')='' then raise exception 'Оқушының аты-жөнін енгізіңіз.'; end if;
  if p_id is null then
    insert into students(class_id, full_name, code, sort) values(p_class, trim(p_name), _new_code(),
      coalesce((select max(sort)+1 from students where class_id=p_class),1)) returning * into r;
  else
    update students set full_name=trim(p_name), class_id=coalesce(p_class,class_id) where id=p_id returning * into r;
  end if;
  return jsonb_build_object('id',r.id,'code',r.code);
end $$;

create or replace function public.ad_student_delete(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from students where id=p_id; end $$;

create or replace function public.ad_student_regen(p_token text, p_id uuid, p_class uuid default null) returns void language plpgsql security definer set search_path=public as $$
declare r record;
begin
  perform _admin(p_token);
  for r in select id from students where (p_id is not null and id=p_id) or (p_id is null and class_id=p_class) loop
    update students set code=_new_code(), failed=0, locked_until=null where id=r.id;
    delete from sessions where student_id=r.id;
  end loop;
end $$;

create or replace function public.ad_student_unlock(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); update students set failed=0, locked_until=null where id=p_id; end $$;

create or replace function public.ad_test_get(p_token text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  return (select to_jsonb(t) || jsonb_build_object(
     'questions',(select coalesce(jsonb_agg(to_jsonb(q) order by q.variant, case q.level when 'A' then 1 when 'B' then 2 else 3 end, q.ord),'[]') from questions q where q.test_id=t.id),
     'assignees',(select coalesce(jsonb_agg(student_id),'[]') from test_assignees where test_id=t.id))
   from tests t where t.id=p_id);
end $$;

create or replace function public.ad_test_save(p_token text, p jsonb) returns uuid language plpgsql security definer set search_path=public as $$
declare tid uuid; q jsonb; keep uuid[] := '{}'; qid uuid; i int := 0;
begin
  perform _admin(p_token);
  if coalesce(trim(p->>'title'),'')='' then raise exception 'Тест атауын енгізіңіз.'; end if;
  tid := nullif(p->>'id','')::uuid;
  if tid is null then insert into tests(title) values(p->>'title') returning id into tid; end if;
  update tests set title=trim(p->>'title'), description=p->>'description',
    topics=coalesce((select array_agg(x) from jsonb_array_elements_text(p->'topics') x),'{}'),
    class_id=nullif(p->>'class_id','')::uuid, duration_min=coalesce((p->>'duration_min')::int,30),
    is_published=coalesce((p->>'is_published')::boolean,false),
    starts_at=nullif(p->>'starts_at','')::timestamptz, ends_at=nullif(p->>'ends_at','')::timestamptz,
    shuffle_questions=coalesce((p->>'shuffle_questions')::boolean,true), shuffle_options=coalesce((p->>'shuffle_options')::boolean,true),
    max_attempts=coalesce((p->>'max_attempts')::int,1), allow_review=coalesce((p->>'allow_review')::boolean,false),
    variant_mode=coalesce(p->>'variant_mode','alternate'), assign_mode=coalesce(p->>'assign_mode','class'), updated_at=now()
  where id=tid;
  delete from test_assignees where test_id=tid;
  insert into test_assignees(test_id, student_id) select tid, x::uuid from jsonb_array_elements_text(coalesce(p->'assignees','[]')) x on conflict do nothing;
  if p ? 'questions' then
    for q in select * from jsonb_array_elements(p->'questions') loop
      i := i+1;
      if jsonb_array_length(q->'options')<>4 then raise exception '%-сұрақта 4 жауап нұсқасы болуы керек.', i; end if;
      if coalesce(trim(q->>'body'),'')='' then raise exception '%-сұрақтың мәтіні бос.', i; end if;
      qid := nullif(q->>'id','')::uuid;
      if qid is not null and exists(select 1 from questions where id=qid and test_id=tid) then
        update questions set variant=(q->>'variant')::smallint, level=q->>'level', topic=q->>'topic', ord=coalesce((q->>'ord')::int,i), body=q->>'body',
          image=nullif(q->>'image',''), options=q->'options', correct=(q->>'correct')::smallint, points=coalesce((q->>'points')::numeric,1),
          solution=q->>'solution', formulas=q->>'formulas' where id=qid;
      else
        insert into questions(test_id,variant,level,topic,ord,body,image,options,correct,points,solution,formulas)
        values(tid,(q->>'variant')::smallint,q->>'level',q->>'topic',coalesce((q->>'ord')::int,i),q->>'body',nullif(q->>'image',''),q->'options',(q->>'correct')::smallint,
          coalesce((q->>'points')::numeric,1),q->>'solution',q->>'formulas') returning id into qid;
      end if;
      keep := keep || qid;
    end loop;
    delete from questions where test_id=tid and not (id = any(keep));
  end if;
  return tid;
end $$;

create or replace function public.ad_test_publish(p_token text, p_id uuid, p_pub boolean) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); update tests set is_published=p_pub, updated_at=now() where id=p_id; end $$;

create or replace function public.ad_test_delete(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from tests where id=p_id; end $$;

create or replace function public.ad_test_copy(p_token text, p_id uuid) returns uuid language plpgsql security definer set search_path=public as $$
declare nid uuid;
begin
  perform _admin(p_token);
  insert into tests(title,description,topics,class_id,duration_min,is_published,shuffle_questions,shuffle_options,max_attempts,allow_review,variant_mode,assign_mode)
  select title||' (көшірме)',description,topics,class_id,duration_min,false,shuffle_questions,shuffle_options,max_attempts,allow_review,variant_mode,assign_mode from tests where id=p_id returning id into nid;
  insert into questions(test_id,variant,level,topic,ord,body,image,options,correct,points,solution,formulas)
  select nid,variant,level,topic,ord,body,image,options,correct,points,solution,formulas from questions where test_id=p_id;
  return nid;
end $$;

create or replace function public.ad_bank(p_token text, p_topic text default null) returns jsonb language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  return (select coalesce(jsonb_agg(jsonb_build_object('id',q.id,'test',t.title,'variant',q.variant,'level',q.level,'topic',q.topic,'body',q.body,'image',q.image,
     'options',q.options,'correct',q.correct,'points',q.points,'solution',q.solution,'formulas',q.formulas) order by q.topic, q.level, t.title),'[]')
   from questions q join tests t on t.id=q.test_id where p_topic is null or q.topic=p_topic);
end $$;

create or replace function public.ad_results(p_token text, p_test uuid) returns jsonb language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  perform _close_expired(null);
  return jsonb_build_object(
    'test',(select to_jsonb(t) from tests t where id=p_test),
    'questions',(select coalesce(jsonb_agg(jsonb_build_object('id',q.id,'variant',q.variant,'level',q.level,'topic',q.topic,'body',q.body,'options',q.options,'correct',q.correct,'points',q.points,'ord',q.ord)
       order by q.variant, case q.level when 'A' then 1 when 'B' then 2 else 3 end, q.ord),'[]') from questions q where test_id=p_test),
    'attempts',(select coalesce(jsonb_agg(jsonb_build_object('id',a.id,'student_id',a.student_id,'name',s.full_name,'class_id',s.class_id,'variant',a.variant,'status',a.status,
       'score',a.score,'max',a.max_score,'correct',a.correct_count,'total',a.total,'started_at',a.started_at,'finished_at',a.finished_at,'deadline',a.deadline,
       'answers',a.answers,'detail',a.detail,'q_order',a.q_order) order by s.sort, a.started_at),'[]') from attempts a join students s on s.id=a.student_id where a.test_id=p_test),
    'extra',(select coalesce(jsonb_object_agg(student_id, n),'{}') from extra_attempts where test_id=p_test)
  );
end $$;

create or replace function public.ad_grant_retake(p_token text, p_test uuid, p_student uuid) returns void language plpgsql security definer set search_path=public as $$
begin
  perform _admin(p_token);
  insert into extra_attempts(test_id,student_id,n) values(p_test,p_student,1)
  on conflict (test_id,student_id) do update set n = extra_attempts.n+1;
end $$;

create or replace function public.ad_attempt_delete(p_token text, p_attempt uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from attempts where id=p_attempt; end $$;

create or replace function public.ad_attempt_finish(p_token text, p_attempt uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); perform _grade(p_attempt); end $$;

-- ===== grants =====
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.public_info(), public.class_students(uuid), public.student_login(uuid,text), public.admin_login(text), public.logout(text),
  public.st_dashboard(text), public.st_start(text,uuid), public.st_attempt(text,uuid), public.st_save(text,uuid,jsonb), public.st_finish(text,uuid,jsonb), public.st_result(text,uuid),
  public.ad_overview(text), public.ad_ranking(text,uuid,int), public.ad_save_settings(text,jsonb), public.ad_change_password(text,text,text),
  public.ad_class_save(text,uuid,text,text), public.ad_class_delete(text,uuid), public.ad_student_save(text,uuid,uuid,text), public.ad_student_delete(text,uuid),
  public.ad_student_regen(text,uuid,uuid), public.ad_student_unlock(text,uuid), public.ad_test_get(text,uuid), public.ad_test_save(text,jsonb),
  public.ad_test_publish(text,uuid,boolean), public.ad_test_delete(text,uuid), public.ad_test_copy(text,uuid), public.ad_bank(text,text),
  public.ad_results(text,uuid), public.ad_grant_retake(text,uuid,uuid), public.ad_attempt_delete(text,uuid), public.ad_attempt_finish(text,uuid)
to anon, authenticated;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;
