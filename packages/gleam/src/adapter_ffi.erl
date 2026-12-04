-module(adapter_ffi).
-export([
    lexicon_graph_gz/0,
    adapter_json/0,
    metadata_json/0,
    signatures_map/0,
    type_descriptor/1,
    origins_for/1,
    non_codec_reason/1,
    definition_type_ids/1
]).

priv_path(Filename) ->
    case code:priv_dir(neco_atproto) of
        {error, _} ->
            filename:join("priv", Filename);
        Dir ->
            Candidate = filename:join(Dir, Filename),
            case filelib:is_file(Candidate) of
                true -> Candidate;
                false -> filename:join("priv", Filename)
            end
    end.

lexicon_graph_gz() ->
    case persistent_term:get({neco_atproto_adapter, graph_gz}, undefined) of
        undefined ->
            case file:read_file(priv_path("lexicon.graph.json.gz")) of
                {ok, Bytes} ->
                    persistent_term:put({neco_atproto_adapter, graph_gz}, Bytes),
                    {ok, Bytes};
                {error, Reason} ->
                    {error, iolist_to_binary(io_lib:format("~p", [Reason]))}
            end;
        Bytes ->
            {ok, Bytes}
    end.

ensure_loaded() ->
    case persistent_term:get({neco_atproto_adapter, index}, undefined) of
        undefined ->
            case {lexicon_graph_gz(), file:read_file(priv_path("adapter_library.json.gz"))} of
                {{ok, GraphGz}, {ok, AdapterGz}} ->
                    GraphDoc = json:decode(zlib:gunzip(GraphGz)),
                    Signatures = maps:get(<<"signatures">>, GraphDoc),
                    AdapterRaw = zlib:gunzip(AdapterGz),
                    AdapterDoc = json:decode(AdapterRaw),
                    Metadata = #{
                        <<"groups">> => maps:get(<<"groups">>, Signatures),
                        <<"annotations">> => maps:get(<<"annotations">>, Signatures),
                        <<"definitions">> => maps:get(<<"definitions">>, Signatures)
                    },
                    MetadataRaw = iolist_to_binary(json:encode(Metadata)),
                    Nodes = maps:get(<<"nodes">>, Signatures),
                    Descriptors = build_descriptors(Nodes),
                    NonCodecs = build_non_codecs(AdapterDoc, Nodes),
                    Origins = build_origins(Signatures),
                    DefTypeIds = build_definition_type_ids(maps:get(<<"definitions">>, Signatures)),
                    Index = #{
                        adapter_json => AdapterRaw,
                        metadata_json => MetadataRaw,
                        signatures => Signatures,
                        descriptors => Descriptors,
                        non_codecs => NonCodecs,
                        origins => Origins,
                        definition_type_ids => DefTypeIds
                    },
                    persistent_term:put({neco_atproto_adapter, index}, Index),
                    {ok, Index};
                {{error, Reason}, _} ->
                    {error, Reason};
                {_, {error, Reason}} ->
                    {error, iolist_to_binary(io_lib:format("~p", [Reason]))}
            end;
        Index ->
            {ok, Index}
    end.

adapter_json() ->
    case ensure_loaded() of
        {ok, #{adapter_json := Raw}} -> {ok, Raw};
        {error, Reason} -> {error, Reason}
    end.

metadata_json() ->
    case ensure_loaded() of
        {ok, #{metadata_json := Raw}} -> {ok, Raw};
        {error, Reason} -> {error, Reason}
    end.

signatures_map() ->
    case ensure_loaded() of
        {ok, #{signatures := Sig}} -> {ok, Sig};
        {error, Reason} -> {error, Reason}
    end.

type_descriptor(TypeId) ->
    case ensure_loaded() of
        {ok, #{descriptors := Map}} ->
            case maps:find(TypeId, Map) of
                {ok, Entry} -> {ok, Entry};
                error -> {error, nil}
            end;
        {error, _} ->
            {error, nil}
    end.

origins_for(TypeId) ->
    case ensure_loaded() of
        {ok, #{origins := Map}} ->
            maps:get(TypeId, Map, []);
        {error, _} ->
            []
    end.

non_codec_reason(TypeId) ->
    case ensure_loaded() of
        {ok, #{non_codecs := Map}} ->
            case maps:find(TypeId, Map) of
                {ok, Reason} -> {ok, Reason};
                error -> {error, nil}
            end;
        {error, _} ->
            {error, nil}
    end.

definition_type_ids(Identity) ->
    case ensure_loaded() of
        {ok, #{definition_type_ids := Map}} ->
            maps:get(Identity, Map, []);
        {error, _} ->
            []
    end.

build_descriptors(Nodes) ->
    lists:foldl(
        fun(Node, Acc) ->
            Id = maps:get(<<"id">>, Node),
            Shape = maps:get(<<"shape">>, Node),
            Kind = maps:get(<<"tag">>, Shape),
            FieldNames = case Kind of
                <<"Product">> ->
                    [maps:get(<<"wire_name">>, F) || F <- maps:get(<<"fields">>, maps:get(<<"value">>, Shape))];
                _ ->
                    []
            end,
            WireTags = case Kind of
                <<"TaggedUnion">> ->
                    [
                        maps:get(<<"wire_tag">>, B)
                        || B <- maps:get(<<"branches">>, maps:get(<<"value">>, Shape)),
                           maps:get(<<"tag">>, maps:get(<<"selector">>, B)) =:= <<"InternalTag">>
                    ];
                <<"Sealed">> ->
                    [maps:get(<<"tag">>, maps:get(<<"fields">>, Shape))];
                _ ->
                    []
            end,
            Encoding = case Kind of
                <<"RawBody">> ->
                    case maps:get(<<"encoding">>, maps:get(<<"fields">>, Shape), null) of
                        null -> {error, nil};
                        Enc -> {ok, Enc}
                    end;
                _ ->
                    {error, nil}
            end,
            Acc#{Id => {Id, Kind, FieldNames, WireTags, Encoding}}
        end,
        #{},
        Nodes
    ).

build_non_codecs(AdapterDoc, Nodes) ->
    M0 = lists:foldl(
        fun(Set, Acc) ->
            Acc#{maps:get(<<"marker_type">>, Set) => <<"permission-set Unit marker">>}
        end,
        #{},
        maps:get(<<"permission_sets">>, AdapterDoc)
    ),
    lists:foldl(
        fun(Node, Acc) ->
            case maps:get(<<"tag">>, maps:get(<<"shape">>, Node)) of
                <<"Opaque">> ->
                    Acc#{maps:get(<<"id">>, Node) => <<"opaque type without value codec">>};
                _ ->
                    Acc
            end
        end,
        M0,
        Nodes
    ).

build_definition_type_ids(Definitions) ->
    lists:foldl(
        fun(Def, Acc) ->
            Id = maps:get(<<"id">>, Def),
            Shape = maps:get(<<"shape">>, Def),
            Ids = definition_shape_type_ids(Shape),
            Acc#{Id => Ids}
        end,
        #{},
        Definitions
    ).

definition_shape_type_ids(#{<<"tag">> := <<"Value">>, <<"value">> := Tid}) ->
    [Tid];
definition_shape_type_ids(#{<<"tag">> := <<"Message">>, <<"value">> := Tid}) ->
    [Tid];
definition_shape_type_ids(#{<<"tag">> := <<"Operation">>, <<"value">> := Op}) ->
    Inputs = [maps:get(<<"type_id">>, maps:get(<<"contract">>, P)) || P <- maps:get(<<"inputs">>, Op)],
    Outputs = [
        maps:get(<<"type_id">>, maps:get(<<"contract">>, P))
        || O <- maps:get(<<"outcomes">>, Op),
           P <- maps:get(<<"value_ports">>, O)
    ],
    Inputs ++ Outputs;
definition_shape_type_ids(_) ->
    [].

to_origin_tuple(Origin) ->
    Source = maps:get(<<"source">>, Origin),
    {
        {
            maps:get(<<"repository">>, Source),
            maps:get(<<"revision">>, Source),
            maps:get(<<"path">>, Source),
            maps:get(<<"content_digest">>, Source)
        },
        maps:get(<<"locator">>, Origin)
    }.

build_origins(Signatures) ->
    Types = lists:foldl(
        fun(Node, Acc) -> Acc#{maps:get(<<"id">>, Node) => maps:get(<<"shape">>, Node)} end,
        #{},
        maps:get(<<"nodes">>, Signatures)
    ),
    {TypeOrigins, DefOrigins} = lists:foldl(
        fun(Binding, {TO, DO}) ->
            Target = maps:get(<<"target">>, Binding),
            Origins = [to_origin_tuple(O) || O <- maps:get(<<"origins">>, Binding)],
            case maps:get(<<"tag">>, Target) of
                <<"Type">> -> {TO#{maps:get(<<"value">>, Target) => Origins}, DO};
                <<"Definition">> -> {TO, DO#{maps:get(<<"value">>, Target) => Origins}};
                _ -> {TO, DO}
            end
        end,
        {#{}, #{}},
        maps:get(<<"provenance">>, Signatures)
    ),
    Associations = lists:foldl(
        fun(Def, Acc) ->
            DefId = maps:get(<<"id">>, Def),
            Ids = definition_shape_type_ids(maps:get(<<"shape">>, Def)),
            lists:foldl(
                fun(Tid, Inner) ->
                    Existing = maps:get(Tid, Inner, []),
                    Inner#{Tid => Existing ++ [DefId]}
                end,
                Acc,
                Ids
            )
        end,
        #{},
        maps:get(<<"definitions">>, Signatures)
    ),
    {Result, _Memo} = lists:foldl(
        fun(Node, {Out, Memo}) ->
            Id = maps:get(<<"id">>, Node),
            {Resolved, Memo1} = resolve_origin(Id, Types, TypeOrigins, DefOrigins, Associations, #{}, Memo),
            {Out#{Id => Resolved}, Memo1}
        end,
        {#{}, #{}},
        maps:get(<<"nodes">>, Signatures)
    ),
    Result.

resolve_origin(Id, Types, TypeOrigins, DefOrigins, Associations, Seen, Memo) ->
    case maps:find(Id, Memo) of
        {ok, Cached} ->
            {Cached, Memo};
        error ->
            case maps:is_key(Id, Seen) orelse not maps:is_key(Id, Types) of
                true ->
                    {[], Memo};
                false ->
                    case maps:get(Id, TypeOrigins, []) of
                        [_ | _] = Direct ->
                            {Direct, Memo#{Id => Direct}};
                        [] ->
                            Shape = maps:get(Id, Types),
                            case maps:get(<<"tag">>, Shape) of
                                <<"Alias">> ->
                                    Target = maps:get(<<"target">>, maps:get(<<"fields">>, Shape)),
                                    {Resolved, Memo1} = resolve_origin(Target, Types, TypeOrigins, DefOrigins, Associations, Seen#{Id => true}, Memo),
                                    case Resolved of
                                        [_ | _] -> {Resolved, Memo1#{Id => Resolved}};
                                        [] -> collect_def_origins(Id, DefOrigins, Associations, Memo1)
                                    end;
                                _ ->
                                    collect_def_origins(Id, DefOrigins, Associations, Memo)
                            end
                    end
            end
    end.

collect_def_origins(Id, DefOrigins, Associations, Memo) ->
    Defs = maps:get(Id, Associations, []),
    Collected = lists:foldl(
        fun(DefId, Acc) ->
            lists:foldl(
                fun(Origin, Inner) ->
                    case lists:member(Origin, Inner) of
                        true -> Inner;
                        false -> Inner ++ [Origin]
                    end
                end,
                Acc,
                maps:get(DefId, DefOrigins, [])
            )
        end,
        [],
        Defs
    ),
    {Collected, Memo#{Id => Collected}}.
