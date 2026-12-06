-module(client_peer_ffi).
-export([start/1, stop/1]).

start(Rounds) ->
    Parent = self(),
    Pid = spawn_link(fun() -> init(Parent, Rounds) end),
    receive
        {Pid, ready, Port} -> {Pid, Port}
    after 5000 ->
        error(peer_start_timeout)
    end.

stop(Pid) ->
    Pid ! {self(), stop},
    receive
        {Pid, Observed} -> Observed
    after 5000 ->
        error(peer_stop_timeout)
    end.

init(Parent, Rounds) ->
    {ok, Listener} = gen_tcp:listen(
        0, [binary, {ip, {127, 0, 0, 1}}, {active, false}, {reuseaddr, true}, {packet, raw}]
    ),
    {ok, Port} = inet:port(Listener),
    Parent ! {self(), ready, Port},
    Observed = loop(Listener, Rounds, []),
    gen_tcp:close(Listener),
    receive
        {From, stop} -> From ! {self(), lists:reverse(Observed)}
    end.

loop(_Listener, 0, Acc) ->
    Acc;
loop(Listener, Remaining, Acc) ->
    {ok, Socket} = gen_tcp:accept(Listener, 30000),
    {Head, Body} = read_request(Socket, <<>>),
    Lines = binary:split(Head, <<"\r\n">>, [global]),
    [ReqLine | HeaderLines] = Lines,
    [_Method, Path, _Proto] = binary:split(ReqLine, <<" ">>, [global]),
    Auth = find_auth(HeaderLines),
    {Status, RespBody} = route(Path, Body),
    RespSize = integer_to_binary(byte_size(RespBody)),
    Response = <<
        "HTTP/1.1 ", Status/binary,
        "\r\nContent-Type: application/json\r\nContent-Length: ", RespSize/binary,
        "\r\nConnection: close\r\n\r\n", RespBody/binary
    >>,
    gen_tcp:send(Socket, Response),
    gen_tcp:close(Socket),
    loop(Listener, Remaining - 1, [{Path, Auth, Body} | Acc]).

read_request(Socket, Buf) ->
    case binary:match(Buf, <<"\r\n\r\n">>) of
        {Pos, 4} ->
            <<Head:Pos/binary, "\r\n\r\n", Rest/binary>> = Buf,
            Len = content_length(Head),
            Body = read_exact(Socket, Rest, Len),
            {Head, Body};
        nomatch ->
            {ok, Chunk} = gen_tcp:recv(Socket, 0, 2000),
            read_request(Socket, <<Buf/binary, Chunk/binary>>)
    end.

read_exact(_Socket, Buf, Len) when byte_size(Buf) >= Len ->
    <<Body:Len/binary, _/binary>> = Buf,
    Body;
read_exact(Socket, Buf, Len) ->
    {ok, Chunk} = gen_tcp:recv(Socket, 0, 2000),
    read_exact(Socket, <<Buf/binary, Chunk/binary>>, Len).

content_length(Head) ->
    Lines = binary:split(Head, <<"\r\n">>, [global]),
    find_cl(Lines).

find_cl([]) -> 0;
find_cl([Line | Rest]) ->
    case binary:split(Line, <<":">>) of
        [Key, Val] ->
            case string:lowercase(Key) of
                <<"content-length">> ->
                    binary_to_integer(string:trim(Val));
                _ ->
                    find_cl(Rest)
            end;
        _ ->
            find_cl(Rest)
    end.

find_auth([]) -> <<"">>;
find_auth([Line | Rest]) ->
    case binary:split(Line, <<":">>) of
        [Key, Val] ->
            case string:lowercase(Key) of
                <<"authorization">> -> string:trim(Val);
                _ -> find_auth(Rest)
            end;
        _ ->
            find_auth(Rest)
    end.

route(<<"/xrpc/com.atproto.server.createSession">>, Body) ->
    case binary:match(Body, <<"bad-password">>) of
        nomatch ->
            {<<"200 OK">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}">>};
        _ ->
            {<<"400 Bad Request">>, <<"{\"error\":\"AccountTakedown\",\"message\":\"taken down\"}">>}
    end;
route(<<"/xrpc/com.atproto.repo.createRecord">>, _Body) ->
    {<<"200 OK">>, <<"{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}">>};
route(Path, _Body) ->
    case {binary:match(Path, <<"/xrpc/app.bsky.actor.getProfile?">>),
          binary:match(Path, <<"/xrpc/app.bsky.feed.getTimeline">>),
          binary:match(Path, <<"/xrpc/app.bsky.feed.getPostThread?">>),
          binary:match(Path, <<"/xrpc/com.atproto.identity.resolveHandle?">>)} of
        {{0, _}, _, _, _} ->
            case binary:match(Path, <<"actor=invalid-profile.test">>) of
                nomatch ->
                    {<<"200 OK">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}">>};
                _ ->
                    {<<"200 OK">>, <<"{\"handle\":\"alice.test\"}">>}
            end;
        {_, {0, _}, _, _} ->
            {<<"200 OK">>, <<"{\"feed\":[]}">>};
        {_, _, {0, _}, _} ->
            {<<"200 OK">>, <<"{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}">>};
        {_, _, _, {0, _}} ->
            {<<"200 OK">>, <<"{\"did\":\"did:plc:alice\"}">>};
        _ ->
            {<<"404 Not Found">>, <<"{\"error\":\"NotFound\",\"message\":\"unknown\"}">>}
    end.
