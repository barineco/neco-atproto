-module(goals_ffi).
-export([load_catalog/0, cache_get/1, cache_put/2]).

load_catalog() ->
    case persistent_term:get({neco_atproto_goals, catalog}, undefined) of
        undefined ->
            Path = catalog_path(),
            case file:read_file(Path) of
                {ok, Gz} ->
                    Raw = zlib:gunzip(Gz),
                    Decoded = json:decode(Raw),
                    Goals = maps:get(<<"goals">>, Decoded),
                    Signatures = maps:get(<<"signatures">>, Decoded),
                    RawRecipes = maps:get(<<"recipes">>, Decoded),
                    Recipes = [encode_recipe(R, Signatures) || R <- RawRecipes],
                    Catalog = {Goals, Recipes},
                    persistent_term:put({neco_atproto_goals, catalog}, Catalog),
                    {ok, Catalog};
                {error, Reason} ->
                    {error, iolist_to_binary(io_lib:format("~p", [Reason]))}
            end;
        Catalog ->
            {ok, Catalog}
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

encode_recipe(Recipe, Signatures) ->
    Id = maps:get(<<"id">>, Recipe),
    Goal = maps:get(<<"goal">>, Recipe),
    Args = [maps:get(<<"id">>, A) || A <- maps:get(<<"arguments">>, Recipe)],
    Sites = [
        {maps:get(<<"id">>, S), maps:get(<<"operation">>, S), maps:get(<<"effect">>, S)}
        || S <- maps:get(<<"sites">>, Recipe)
    ],
    ExpectedJson = iolist_to_binary(json:encode(maps:get(<<"expected_basis">>, Recipe))),
    Exchange = #{
        <<"schema">> => <<"ncoh-checked-generation@5">>,
        <<"basis">> => maps:get(<<"basis">>, Recipe),
        <<"signatures">> => Signatures,
        <<"composition">> => maps:get(<<"composition">>, Recipe),
        <<"entrypoints">> => []
    },
    ExchangeJson = iolist_to_binary(json:encode(Exchange)),
    {Id, Goal, Args, Sites, ExpectedJson, ExchangeJson}.

cache_get(Key) ->
    case persistent_term:get({neco_atproto_goals, admitted, Key}, undefined) of
        undefined -> {error, nil};
        Val -> {ok, Val}
    end.

cache_put(Key, Val) ->
    persistent_term:put({neco_atproto_goals, admitted, Key}, Val),
    nil.
