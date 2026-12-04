-module(client_ffi).
-export([utc_rfc3339_now/0, with_cell/2, cell_get/1, cell_set/2, cached_wire_context/1]).

utc_rfc3339_now() ->
    Seconds = erlang:system_time(second),
    list_to_binary(calendar:system_time_to_rfc3339(Seconds, [{unit, second}, {offset, "Z"}])).

with_cell(Initial, Fun) ->
    Tid = ets:new(neco_atproto_client_cell, [set, private]),
    ets:insert(Tid, {value, Initial}),
    try
        Fun(Tid)
    after
        ets:delete(Tid)
    end.

cell_get(Tid) ->
    [{value, Value}] = ets:lookup(Tid, value),
    Value.

cell_set(Tid, Value) ->
    ets:insert(Tid, {value, Value}),
    nil.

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
