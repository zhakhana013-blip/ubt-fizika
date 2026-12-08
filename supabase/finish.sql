-- ҰБТ ФИЗИКА: қалған функциялар мен қолжетімділік ережелері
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

create or replace function public.logout(p_token text) returns void language sql security definer set search_path=public as $$
delete from sessions where token=p_token;
$$;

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

create or replace function public.ad_class_delete(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from classes where id=p_id; end $$;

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

create or replace function public.ad_test_delete(p_token text, p_id uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from tests where id=p_id; end $$;

create or replace function public.ad_attempt_delete(p_token text, p_attempt uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform _admin(p_token); delete from attempts where id=p_attempt; end $$;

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
