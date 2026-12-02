-module(retry_rule_set_peer_ffi).
-export([peer_start/1, peer_join/1]).

peer_start(Rounds) ->
    Parent = self(),
    Pid = spawn_link(fun() -> peer_init(Parent, Rounds) end),
    receive
        {Pid, ready, Port} -> {Pid, Port}
    after 5000 ->
        error(peer_start_timeout)
    end.

peer_init(Parent, Rounds) ->
    {ok, Listener} = gen_tcp:listen(
        0, [binary, {ip, {127, 0, 0, 1}}, {active, false}, {reuseaddr, true}, {packet, raw}]
    ),
    {ok, Port} = inet:port(Listener),
    Parent ! {self(), ready, Port},
    Count = accept_loop(Listener, Rounds, 0),
    gen_tcp:close(Listener),
    receive
        {From, join} -> From ! {self(), Count}
    end.

accept_loop(_Listener, Rounds, Count) when Count >= Rounds ->
    Count;
accept_loop(Listener, Rounds, Count) ->
    {ok, Socket} = gen_tcp:accept(Listener, 5000),
    {ok, Request} = gen_tcp:recv(Socket, 0, 2000),
    Prefix = <<"GET /xrpc/com.atproto.identity.resolveHandle?handle=alice.test HTTP/1.1">>,
    PrefixSize = byte_size(Prefix),
    case Request of
        <<Head:PrefixSize/binary, _/binary>> when Head =:= Prefix -> ok;
        _ -> error({unexpected_request, Request})
    end,
    Body = <<"{\"did\":\"did:plc:alice\"}">>,
    BodySize = integer_to_binary(byte_size(Body)),
    Response = <<
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
        BodySize/binary,
        "\r\n\r\n",
        Body/binary
    >>,
    gen_tcp:send(Socket, Response),
    gen_tcp:close(Socket),
    accept_loop(Listener, Rounds, Count + 1).

peer_join(Pid) ->
    Pid ! {self(), join},
    receive
        {Pid, Count} -> Count
    after 5000 ->
        error(peer_join_timeout)
    end.
