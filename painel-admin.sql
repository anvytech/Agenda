BEGIN;

CREATE SCHEMA IF NOT EXISTS anvy_privado;

CREATE TABLE anvy_privado.administradores (
  usuario_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE RESTRICT,
  proprietario boolean NOT NULL DEFAULT false
);

CREATE UNIQUE INDEX anvy_um_proprietario
ON anvy_privado.administradores (proprietario) WHERE proprietario;

REVOKE ALL ON SCHEMA anvy_privado FROM PUBLIC, anon, authenticated;
REVOKE ALL ON anvy_privado.administradores FROM PUBLIC, anon, authenticated;

CREATE FUNCTION public.anvy_permissao_admin()
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
  SELECT jsonb_build_object(
    'admin', EXISTS (
      SELECT 1 FROM anvy_privado.administradores WHERE usuario_id = auth.uid()
    ),
    'proprietario', EXISTS (
      SELECT 1 FROM anvy_privado.administradores
      WHERE usuario_id = auth.uid() AND proprietario
    )
  );
$$;

CREATE FUNCTION public.anvy_admin_usuarios(p_pagina integer)
RETURNS TABLE (id uuid, email text, nome text, administrador boolean, proprietario boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM anvy_privado.administradores a WHERE a.usuario_id = auth.uid()
  ) THEN
    RAISE EXCEPTION 'Acesso administrativo necessário.' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT u.id, u.email::text, COALESCE(p.nome_completo, u.raw_user_meta_data->>'nome_completo'),
         a.usuario_id IS NOT NULL, COALESCE(a.proprietario, false)
  FROM auth.users u
  LEFT JOIN public.profiles p ON p.id = u.id
  LEFT JOIN anvy_privado.administradores a ON a.usuario_id = u.id
  ORDER BY u.created_at DESC, u.id
  LIMIT 26 OFFSET (GREATEST(p_pagina, 0)::bigint * 25);
END;
$$;

CREATE FUNCTION public.anvy_admin_agendamentos(p_pagina integer)
RETURNS TABLE (id uuid, inicio timestamptz, fim timestamptz, status text,
               servico text, profissional text, cliente text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM anvy_privado.administradores a WHERE a.usuario_id = auth.uid()
  ) THEN
    RAISE EXCEPTION 'Acesso administrativo necessário.' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT a.id, a.inicio, a.fim, a.status, s.nome, pr.nome_profissional,
         COALESCE(p.nome_completo, u.raw_user_meta_data->>'nome_completo', u.email::text)
  FROM public.agendamentos a
  LEFT JOIN public.servicos s ON s.id = a.servico_id
  LEFT JOIN public.profissionais pr ON pr.id = a.profissional_id
  LEFT JOIN public.profiles p ON p.id = a.cliente_id
  LEFT JOIN auth.users u ON u.id = a.cliente_id
  ORDER BY a.inicio DESC NULLS LAST, a.id
  LIMIT 26 OFFSET (GREATEST(p_pagina, 0)::bigint * 25);
END;
$$;

CREATE FUNCTION public.anvy_admin_definir_acesso(p_usuario uuid, p_conceder boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM anvy_privado.administradores a
    WHERE a.usuario_id = auth.uid() AND a.proprietario
  ) THEN
    RAISE EXCEPTION 'Somente a proprietária pode gerenciar administradores.' USING ERRCODE = '42501';
  END IF;

  IF p_usuario IS NULL OR p_conceder IS NULL OR p_usuario = auth.uid() THEN
    RAISE EXCEPTION 'Escolha outra conta para alterar o acesso.';
  END IF;

  IF p_conceder THEN
    INSERT INTO anvy_privado.administradores (usuario_id)
    VALUES (p_usuario) ON CONFLICT (usuario_id) DO NOTHING;
  ELSE
    DELETE FROM anvy_privado.administradores a
    WHERE a.usuario_id = p_usuario AND NOT a.proprietario;
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.anvy_permissao_admin(),
  public.anvy_admin_usuarios(integer), public.anvy_admin_agendamentos(integer),
  public.anvy_admin_definir_acesso(uuid, boolean)
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.anvy_permissao_admin(),
  public.anvy_admin_usuarios(integer), public.anvy_admin_agendamentos(integer),
  public.anvy_admin_definir_acesso(uuid, boolean)
TO authenticated;

COMMIT;

-- Depois de criar e confirmar sua conta, execute este comando separadamente.
-- Substitua o e-mail de exemplo pelo e-mail da sua própria conta no Supabase.
--
-- INSERT INTO anvy_privado.administradores (usuario_id, proprietario)
-- SELECT id, true FROM auth.users
-- WHERE lower(email) = lower('SEU_EMAIL_AQUI') AND email_confirmed_at IS NOT NULL
-- RETURNING usuario_id;
