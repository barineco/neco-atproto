-module(goals_ffi).
-export([load_catalog/0, resolve_catalog_json/1, cache_get/1, cache_put/2]).

load_catalog() ->
    case persistent_term:get({neco_atproto_goals, catalog}, undefined) of
        undefined ->
            Path = catalog_path(),
            case {file:read_file(Path), adapter_ffi:signatures_map()} of
                {{ok, Gz}, {ok, Signatures}} ->
                    Raw = zlib:gunzip(Gz),
                    case decode_and_resolve(Raw) of
                        {ok, Resolved} ->
                            Goals = maps:get(<<"goals">>, Resolved),
                            RawRecipes = maps:get(<<"recipes">>, Resolved),
                            SignaturesJson = iolist_to_binary(json:encode(Signatures)),
                            Recipes = [encode_recipe(R, SignaturesJson) || R <- RawRecipes],
                            Catalog = {Goals, Recipes},
                            persistent_term:put({neco_atproto_goals, catalog}, Catalog),
                            {ok, Catalog};
                        {error, Reason} ->
                            {error, Reason}
                    end;
                {{error, Reason}, _} ->
                    {error, iolist_to_binary(io_lib:format("~p", [Reason]))};
                {_, {error, Reason}} ->
                    {error, Reason}
            end;
        Catalog ->
            {ok, Catalog}
    end.

resolve_catalog_json(Text) ->
    case decode_and_resolve(Text) of
        {ok, _} -> {ok, nil};
        {error, Reason} -> {error, Reason}
    end.

decode_and_resolve(Text) ->
    try json:decode(Text) of
        Decoded when is_map(Decoded) ->
            case maps:get(<<"schema">>, Decoded, undefined) of
                <<"atproto-goal-catalog@3">> ->
                    case {maps:get(<<"shared">>, Decoded, undefined), maps:get(<<"recipes">>, Decoded, undefined)} of
                        {SharedRaw, RecipesRaw} when is_list(SharedRaw), is_list(RecipesRaw) ->
                            case resolve_shared(SharedRaw, 0, #{}) of
                                {ok, ResolvedMap, Count} ->
                                    case resolve_list(RecipesRaw, ResolvedMap, Count, []) of
                                        {ok, ResolvedRecipes} ->
                                            {ok, maps:remove(<<"shared">>, Decoded#{<<"recipes">> => ResolvedRecipes})};
                                        {error, Reason} ->
                                            {error, Reason}
                                    end;
                                {error, Reason} ->
                                    {error, Reason}
                            end;
                        _ ->
                            {error, <<"goal catalog missing shared table or recipes array">>}
                    end;
                Other ->
                    {error, iolist_to_binary(io_lib:format("unsupported goal catalog schema: ~p", [Other]))}
            end;
        _ ->
            {error, <<"goal catalog root must be an object">>}
    catch
        _:Reason ->
            {error, iolist_to_binary(io_lib:format("invalid goal catalog JSON: ~p", [Reason]))}
    end.

resolve_shared([], Count, Acc) ->
    {ok, Acc, Count};
resolve_shared([Item | Rest], Index, Acc) ->
    case resolve_node(Item, Acc, Index) of
        {ok, Expanded} ->
            resolve_shared(Rest, Index + 1, Acc#{Index => Expanded});
        {error, Reason} ->
            {error, Reason}
    end.

resolve_list([], _Resolved, _Limit, Acc) ->
    {ok, lists:reverse(Acc)};
resolve_list([Item | Rest], Resolved, Limit, Acc) ->
    case resolve_node(Item, Resolved, Limit) of
        {ok, Expanded} ->
            resolve_list(Rest, Resolved, Limit, [Expanded | Acc]);
        {error, Reason} ->
            {error, Reason}
    end.

resolve_node(List, Resolved, Limit) when is_list(List) ->
    resolve_list(List, Resolved, Limit, []);
resolve_node(Map, Resolved, Limit) when is_map(Map) ->
    case maps:is_key(<<"$catalog_ref">>, Map) of
        true ->
            case maps:size(Map) of
                1 ->
                    Idx = maps:get(<<"$catalog_ref">>, Map),
                    case is_integer(Idx) andalso Idx >= 0 andalso Idx < Limit of
                        true -> {ok, maps:get(Idx, Resolved)};
                        false -> {error, iolist_to_binary(io_lib:format("missing or cyclic $catalog_ref: ~p", [Idx]))}
                    end;
                _ ->
                    {error, <<"malformed $catalog_ref object">>}
            end;
        false ->
            resolve_map_entries(maps:to_list(Map), Resolved, Limit, #{})
    end;
resolve_node(Other, _Resolved, _Limit) ->
    {ok, Other}.

resolve_map_entries([], _Resolved, _Limit, Acc) ->
    {ok, Acc};
resolve_map_entries([{K, V} | Rest], Resolved, Limit, Acc) ->
    case resolve_node(V, Resolved, Limit) of
        {ok, Expanded} ->
            resolve_map_entries(Rest, Resolved, Limit, Acc#{K => Expanded});
        {error, Reason} ->
            {error, Reason}
    end.

catalog_path() ->
    case code:priv_dir(neco_atproto) of
        {error, _} ->
            "priv/goals_catalog.json.gz";
        Dir ->
            Candidate = filename:join(Dir, "goals_catalog.json.gz"),
            case filelib:is_file(Candidate) of
                true -> Candidate;
                false -> "priv/goals_catalog.json.gz"
            end
    end.

encode_recipe(Recipe, SignaturesJson) ->
    Id = maps:get(<<"id">>, Recipe),
    Goal = maps:get(<<"goal">>, Recipe),
    Args = [maps:get(<<"id">>, A) || A <- maps:get(<<"arguments">>, Recipe)],
    Sites = [
        {maps:get(<<"id">>, S), maps:get(<<"operation">>, S), maps:get(<<"effect">>, S)}
        || S <- maps:get(<<"sites">>, Recipe)
    ],
    ExpectedJson = iolist_to_binary(json:encode(maps:get(<<"expected_basis">>, Recipe))),
    BasisJson = iolist_to_binary(json:encode(maps:get(<<"basis">>, Recipe))),
    CompJson = iolist_to_binary(json:encode(maps:get(<<"composition">>, Recipe))),
    ExchangeJson = iolist_to_binary([
        <<"{\"schema\":\"ncoh-checked-generation@5\",\"basis\":">>,
        BasisJson,
        <<",\"signatures\":">>,
        SignaturesJson,
        <<",\"composition\":">>,
        CompJson,
        <<",\"entrypoints\":[]}">>
    ]),
    {Id, Goal, Args, Sites, ExpectedJson, ExchangeJson}.

cache_get(Key) ->
    case persistent_term:get({neco_atproto_goals, admitted, Key}, undefined) of
        undefined -> {error, nil};
        Val -> {ok, Val}
    end.

cache_put(Key, Val) ->
    persistent_term:put({neco_atproto_goals, admitted, Key}, Val),
    nil.
