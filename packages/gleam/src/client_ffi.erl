-module(client_ffi).
-export([utc_rfc3339_now/0, cached_wire_context/1]).

utc_rfc3339_now() ->
    Seconds = erlang:system_time(second),
    list_to_binary(calendar:system_time_to_rfc3339(Seconds, [{unit, second}, {offset, "Z"}])).

cached_wire_context(InitFn) ->
    Key = {neco_atproto_client, wire_context},
    case persistent_term:get(Key, undefined) of
        undefined ->
            case InitFn() of
                {ok, Ctx} ->
                    persistent_term:put(Key, Ctx),
                    {ok, Ctx};
                Err ->
                    Err
            end;
        Ctx ->
            {ok, Ctx}
    end.
