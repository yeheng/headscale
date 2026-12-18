--
-- PostgreSQL database dump
--

\restrict 3gLqghTh3wH43uycnumC9zcv0qdQflCYhiCF0wtLJALjj5qMJjTqZfIXecukum3

-- Dumped from database version 18.7 (Homebrew)
-- Dumped by pg_dump version 18.7 (Homebrew)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credentials (
    id bigint NOT NULL,
    kind text NOT NULL,
    identifier text,
    hash bytea,
    user_id bigint,
    description text,
    scopes text,
    tags text,
    reusable boolean,
    ephemeral boolean DEFAULT false,
    used boolean DEFAULT false,
    last_seen timestamp with time zone,
    client_id text,
    created_at timestamp with time zone,
    expiration timestamp with time zone,
    revoked timestamp with time zone,
    created_by_token boolean DEFAULT false,
    created_by_user_id bigint,
    first_used timestamp with time zone,
    CONSTRAINT chk_credentials_hash CHECK (((hash IS NOT NULL) OR (revoked IS NOT NULL))),
    CONSTRAINT chk_credentials_hash_format CHECK (((hash IS NULL) OR (SUBSTRING(hash FROM 1 FOR 1) = '\x24'::bytea))),
    CONSTRAINT credentials_kind_check CHECK ((kind = ANY (ARRAY['api'::text, 'authkey'::text, 'oauth_client'::text, 'oauth_token'::text])))
);


--
-- Name: credentials_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.credentials_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: credentials_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.credentials_id_seq OWNED BY public.credentials.id;


--
-- Name: database_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.database_versions (
    id bigint NOT NULL,
    version text NOT NULL,
    updated_at timestamp with time zone
);


--
-- Name: database_versions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.database_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: database_versions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.database_versions_id_seq OWNED BY public.database_versions.id;


--
-- Name: migrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.migrations (
    id character varying(255) NOT NULL
);


--
-- Name: nodes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.nodes (
    id bigint NOT NULL,
    machine_key text,
    node_key text,
    disco_key text,
    endpoints text,
    host_info text,
    ipv4 text,
    ipv6 text,
    last_control_address text,
    hostname text,
    given_name character varying(63),
    user_id bigint,
    register_method text,
    created_by_user_id bigint,
    tags text,
    auth_key_id bigint,
    ephemeral boolean DEFAULT false,
    expiry timestamp with time zone,
    key_expiry_disabled boolean DEFAULT false,
    last_seen timestamp with time zone,
    approved_routes text,
    auto_approved_routes text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    deleted_at timestamp with time zone
);


--
-- Name: nodes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.nodes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: nodes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.nodes_id_seq OWNED BY public.nodes.id;


--
-- Name: policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policies (
    id bigint NOT NULL,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    deleted_at timestamp with time zone,
    data text
);


--
-- Name: policies_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.policies_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: policies_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.policies_id_seq OWNED BY public.policies.id;


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id bigint NOT NULL,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    deleted_at timestamp with time zone,
    name text,
    display_name text,
    email text,
    provider_identifier text,
    provider text,
    profile_pic_url text
);


--
-- Name: users_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.users_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;


--
-- Name: credentials id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credentials ALTER COLUMN id SET DEFAULT nextval('public.credentials_id_seq'::regclass);


--
-- Name: database_versions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.database_versions ALTER COLUMN id SET DEFAULT nextval('public.database_versions_id_seq'::regclass);


--
-- Name: nodes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes ALTER COLUMN id SET DEFAULT nextval('public.nodes_id_seq'::regclass);


--
-- Name: policies id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies ALTER COLUMN id SET DEFAULT nextval('public.policies_id_seq'::regclass);


--
-- Name: users id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);


--
-- Data for Name: credentials; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.credentials (id, kind, identifier, hash, user_id, description, scopes, tags, reusable, ephemeral, used, last_seen, client_id, created_at, expiration, revoked, created_by_token, created_by_user_id, first_used) FROM stdin;
1	authkey	6ddecabfb878	\\x247368613235362433633466636366633537343537333737636231346439313163353362616438333364646634323735306335613163343062343036366365396130613561323037	1	alice key	\N	[]	f	f	f	\N		2026-12-14 22:20:52.503244+08	2999-08-27 08:00:00+08	\N	f	\N	\N
2	authkey	f96b73653e10	\\x247368613235362462363063306230643064363666356464663431366661633134303038653436353933393938396530316232633130656438306231336663616139636363646661	\N	CI runners	\N	["tag:server"]	t	f	f	\N		2026-12-14 22:20:52.53528+08	2999-08-27 08:00:00+08	\N	f	\N	\N
3	api	0123456789ab	\\x247368613235362432613861626661386362393930363239303433373835343139336361366263613431643464346532366431643435346264363661333531353830393565373337	\N	\N	\N	\N	\N	f	f	\N	\N	2026-12-14 22:20:52.600569+08	\N	\N	f	\N	\N
\.


--
-- Data for Name: database_versions; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.database_versions (id, version, updated_at) FROM stdin;
1	v0.29.1-0.20261203200604-f0c10b2a80a6+dirty	2026-12-14 22:20:50.923736+08
\.


--
-- Data for Name: migrations; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migrations (id) FROM stdin;
SCHEMA_INIT
202606181200-recover-null-tags-node-user-id
202606191500-api-key-user-id
202606191501-pre-auth-key-description
202606201200-pre-auth-key-revoked
202606211200-oauth-clients-and-tokens
202607241200-clear-tagged-node-expiry
202609231200-create-credentials
202609231300-migrate-to-credentials
202610211200-node-auto-approved-routes
202610211300-node-ephemeral
202610221200-credential-created-by-token
202611041200-node-last-control-address
202611171200-node-key-expiry-disabled
202611201200-created-by-user
202611252300-credential-first-used
\.


--
-- Data for Name: nodes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.nodes (id, machine_key, node_key, disco_key, endpoints, host_info, ipv4, ipv6, last_control_address, hostname, given_name, user_id, register_method, created_by_user_id, tags, auth_key_id, ephemeral, expiry, key_expiry_disabled, last_seen, approved_routes, auto_approved_routes, created_at, updated_at, deleted_at) FROM stdin;
1	mkey:12d2e207a164e1f623367f52c701c2a4d0b2d78479a8d5a71057402f37155567	nodekey:57671f37147d15d4927096d13444532d5bdad22511e3fd1b6889bc5113f6db6a	discokey:0000000000000000000000000000000000000000000000000000000000000000	\N	{"Hostname":"fake-1","RoutableIPs":["10.0.0.0/8","192.168.0.0/24"]}	100.64.0.1	fd7a:115c:a1e0::1	\N	fake-1	fake-1	1	cli	1	\N	\N	f	\N	f	2026-12-14 22:20:52.0065+08	\N	\N	2026-12-14 22:20:52.006935+08	2026-12-14 22:20:52.006935+08	\N
\.


--
-- Data for Name: policies; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.policies (id, created_at, updated_at, deleted_at, data) FROM stdin;
\.


--
-- Data for Name: users; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.users (id, created_at, updated_at, deleted_at, name, display_name, email, provider_identifier, provider, profile_pic_url) FROM stdin;
1	2026-12-14 22:20:51.059584+08	2026-12-14 22:20:51.059584+08	\N	alice			\N		
2	2026-12-14 22:20:51.470191+08	2026-12-14 22:20:51.470191+08	\N	bob			\N		
\.


--
-- Name: credentials_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.credentials_id_seq', 3, true);


--
-- Name: database_versions_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.database_versions_id_seq', 1, false);


--
-- Name: nodes_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.nodes_id_seq', 1, true);


--
-- Name: policies_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.policies_id_seq', 1, false);


--
-- Name: users_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.users_id_seq', 2, true);


--
-- Name: credentials credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credentials
    ADD CONSTRAINT credentials_pkey PRIMARY KEY (id);


--
-- Name: database_versions database_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.database_versions
    ADD CONSTRAINT database_versions_pkey PRIMARY KEY (id);


--
-- Name: migrations migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.migrations
    ADD CONSTRAINT migrations_pkey PRIMARY KEY (id);


--
-- Name: nodes nodes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT nodes_pkey PRIMARY KEY (id);


--
-- Name: policies policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies
    ADD CONSTRAINT policies_pkey PRIMARY KEY (id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: idx_credentials_identifier; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_credentials_identifier ON public.credentials USING btree (kind, identifier);


--
-- Name: idx_credentials_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_credentials_user_id ON public.credentials USING btree (user_id);


--
-- Name: idx_name_no_provider_identifier; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_name_no_provider_identifier ON public.users USING btree (name) WHERE (provider_identifier IS NULL);


--
-- Name: idx_name_provider_identifier; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_name_provider_identifier ON public.users USING btree (name, provider_identifier);


--
-- Name: idx_nodes_auth_key_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_nodes_auth_key_id ON public.nodes USING btree (auth_key_id);


--
-- Name: idx_policies_deleted_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_policies_deleted_at ON public.policies USING btree (deleted_at);


--
-- Name: idx_provider_identifier; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_provider_identifier ON public.users USING btree (provider_identifier) WHERE (provider_identifier IS NOT NULL);


--
-- Name: idx_users_deleted_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_users_deleted_at ON public.users USING btree (deleted_at);


--
-- Name: credentials fk_credentials_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credentials
    ADD CONSTRAINT fk_credentials_user FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: nodes fk_nodes_auth_key; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT fk_nodes_auth_key FOREIGN KEY (auth_key_id) REFERENCES public.credentials(id);


--
-- Name: nodes fk_nodes_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT fk_nodes_user FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--

\unrestrict 3gLqghTh3wH43uycnumC9zcv0qdQflCYhiCF0wtLJALjj5qMJjTqZfIXecukum3

