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
    {Status, ContentType, RespBody} = route(Path, Body, Auth),
    RespSize = integer_to_binary(byte_size(RespBody)),
    Response = <<
        "HTTP/1.1 ", Status/binary,
        "\r\nContent-Type: ", ContentType/binary,
        "\r\nContent-Length: ", RespSize/binary,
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

route(<<"/xrpc/com.atproto.server.createSession">>, Body, _Auth) ->
    case {binary:match(Body, <<"bad-password">>), binary:match(Body, <<"bad-ct">>)} of
        {nomatch, nomatch} ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}">>};
        {_, nomatch} ->
            {<<"400 Bad Request">>, <<"application/json">>, <<"{\"error\":\"AccountTakedown\",\"message\":\"taken down\"}">>};
        _ ->
            {<<"200 OK">>, <<"text/html">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}">>}
    end;
route(<<"/xrpc/com.atproto.repo.createRecord">>, Body, _Auth) ->
    case {binary:match(Body, <<"__missing__">>),
          binary:match(Body, <<"__malformed__">>),
          binary:match(Body, <<"__empty__">>),
          binary:match(Body, <<"__utf8__">>),
          binary:match(Body, <<"__html__">>),
          binary:match(Body, <<"__charset__">>),
          binary:match(Body, <<"__dup__">>)} of
        {nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch} ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}">>};
        {{_, _}, _, _, _, _, _, _} ->
            {<<"200 OK">>, <<"application/json">>, <<"{}">>};
        {_, {_, _}, _, _, _, _, _} ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"uri\":">>};
        {_, _, {_, _}, _, _, _, _} ->
            {<<"200 OK">>, <<"application/json">>, <<>>};
        {_, _, _, {_, _}, _, _, _} ->
            {<<"200 OK">>, <<"application/json">>, <<255, 254, 0>>};
        {_, _, _, _, {_, _}, _, _} ->
            {<<"200 OK">>, <<"text/html">>, <<"<html>bad</html>">>};
        {_, _, _, _, _, {_, _}, _} ->
            {<<"200 OK">>, <<"application/json; charset=utf-8">>, <<"{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}">>};
        {_, _, _, _, _, _, {_, _}} ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/1\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/2\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}">>}
    end;
route(<<"/xrpc/app.bsky.actor.getPreferences">>, _Body, Auth) ->
    case Auth of
        <<"Bearer pref-missing-adult">> ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#adultContentPref\"}]}">>};
        <<"Bearer pref-missing-nux">> ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#nuxs\",\"id\":\"n1\"}]}">>};
        <<"Bearer pref-missing-nux-item">> ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#bskyAppStatePref\",\"nuxs\":[{\"id\":\"n1\"}]}]}">>};
        <<"Bearer pref-optional-absent">> ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#feedViewPref\",\"feed\":\"home\"},{\"$type\":\"app.bsky.actor.defs#mutedWordsPref\",\"items\":[{\"id\":\"mw1\",\"value\":\"spoiler\",\"targets\":[\"content\"]}]},{\"$type\":\"app.bsky.actor.defs#verificationPrefs\"},{\"$type\":\"app.bsky.actor.defs#liveEventPreferences\"}]}">>};
        _ ->
            {<<"200 OK">>, <<"application/json">>, <<"{\"preferences\":[]}">>}
    end;
route(<<"/xrpc/app.bsky.actor.putPreferences">>, Body, _Auth) ->
    case binary:match(Body, <<"personalDetailsPref">>) of
        nomatch -> {<<"200 OK">>, <<"application/json">>, <<>>};
        _ -> {<<"200 OK">>, <<"application/json">>, <<"{}">>}
    end;
route(Path, _Body, _Auth) ->
    case {binary:match(Path, <<"/xrpc/app.bsky.actor.getProfile?">>),
          binary:match(Path, <<"/xrpc/app.bsky.feed.getTimeline">>),
          binary:match(Path, <<"/xrpc/app.bsky.feed.getPostThread?">>),
          binary:match(Path, <<"/xrpc/com.atproto.identity.resolveHandle?">>),
          binary:match(Path, <<"/xrpc/com.atproto.sync.getRepo?">>)} of
        {{0, _}, _, _, _, _} ->
            case {binary:match(Path, <<"actor=invalid-profile.test">>),
                  binary:match(Path, <<"actor=malformed-json.test">>),
                  binary:match(Path, <<"actor=empty-body.test">>),
                  binary:match(Path, <<"actor=invalid-utf8.test">>),
                  binary:match(Path, <<"actor=html-ct.test">>),
                  binary:match(Path, <<"actor=charset-utf8.test">>),
                  binary:match(Path, <<"actor=charset-latin1.test">>),
                  binary:match(Path, <<"actor=dup-key.test">>),
                  binary:match(Path, <<"actor=large-int.test">>)} of
                {nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}">>};
                {{_, _}, _, _, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"handle\":\"alice.test\"}">>};
                {_, {_, _}, _, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":">>};
                {_, _, {_, _}, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<>>};
                {_, _, _, {_, _}, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<255, 254, 0>>};
                {_, _, _, _, {_, _}, _, _, _, _} ->
                    {<<"200 OK">>, <<"text/html">>, <<"<html>bad</html>">>};
                {_, _, _, _, _, {_, _}, _, _, _} ->
                    {<<"200 OK">>, <<"Application/JSON; Charset=\"UTF-8\"">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}">>};
                {_, _, _, _, _, _, {_, _}, _, _} ->
                    {<<"200 OK">>, <<"application/json; charset=latin1">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}">>};
                {_, _, _, _, _, _, _, {_, _}, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\",\"did\":\"did:plc:bob\",\"handle\":\"alice.test\"}">>};
                {_, _, _, _, _, _, _, _, {_, _}} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\",\"followersCount\":9007199254740993}">>}
            end;
        {_, {0, _}, _, _, _} ->
            case {binary:match(Path, <<"cursor=missing">>),
                  binary:match(Path, <<"cursor=malformed">>),
                  binary:match(Path, <<"cursor=empty">>),
                  binary:match(Path, <<"cursor=utf8">>),
                  binary:match(Path, <<"cursor=html">>),
                  binary:match(Path, <<"cursor=charset">>),
                  binary:match(Path, <<"cursor=dup">>),
                  binary:match(Path, <<"cursor=large-int">>)} of
                {nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"feed\":[]}">>};
                {{_, _}, _, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{}">>};
                {_, {_, _}, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"feed\":">>};
                {_, _, {_, _}, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<>>};
                {_, _, _, {_, _}, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<255, 254, 0>>};
                {_, _, _, _, {_, _}, _, _, _} ->
                    {<<"200 OK">>, <<"text/html">>, <<"<html>bad</html>">>};
                {_, _, _, _, _, {_, _}, _, _} ->
                    {<<"200 OK">>, <<"application/json; charset=utf-8">>, <<"{\"feed\":[]}">>};
                {_, _, _, _, _, _, {_, _}, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"feed\":[],\"feed\":[]}">>};
                {_, _, _, _, _, _, _, {_, _}} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"feed\":[{\"post\":{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"author\":{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"},\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"hi\",\"createdAt\":\"2026-12-04T00:00:00Z\"},\"indexedAt\":\"2026-12-04T00:00:00Z\",\"likeCount\":9007199254740993}}]}">>}
            end;
        {_, _, {0, _}, _, _} ->
            case {binary:match(Path, <<"%2Fmissing">>),
                  binary:match(Path, <<"%2Fmalformed">>),
                  binary:match(Path, <<"%2Fempty">>),
                  binary:match(Path, <<"%2Futf8">>),
                  binary:match(Path, <<"%2Fhtml">>),
                  binary:match(Path, <<"%2Fcharset">>),
                  binary:match(Path, <<"%2Fdup">>),
                  binary:match(Path, <<"%2Flargeint">>)} of
                {nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}">>};
                {{_, _}, _, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{}">>};
                {_, {_, _}, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"thread\":">>};
                {_, _, {_, _}, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<>>};
                {_, _, _, {_, _}, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<255, 254, 0>>};
                {_, _, _, _, {_, _}, _, _, _} ->
                    {<<"200 OK">>, <<"text/html">>, <<"<html>bad</html>">>};
                {_, _, _, _, _, {_, _}, _, _} ->
                    {<<"200 OK">>, <<"application/json; charset=utf-8">>, <<"{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}">>};
                {_, _, _, _, _, _, {_, _}, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/1\",\"notFound\":true},\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/2\",\"notFound\":true}}">>};
                {_, _, _, _, _, _, _, {_, _}} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"thread\":{\"$type\":\"app.bsky.feed.defs#threadViewPost\",\"post\":{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"author\":{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"},\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"hi\",\"createdAt\":\"2026-12-04T00:00:00Z\"},\"indexedAt\":\"2026-12-04T00:00:00Z\",\"likeCount\":9007199254740993}}}">>}
            end;
        {_, _, _, {0, _}, _} ->
            case {binary:match(Path, <<"handle=missing.test">>),
                  binary:match(Path, <<"handle=malformed.test">>),
                  binary:match(Path, <<"handle=empty.test">>),
                  binary:match(Path, <<"handle=utf8.test">>),
                  binary:match(Path, <<"handle=html.test">>),
                  binary:match(Path, <<"handle=charset.test">>),
                  binary:match(Path, <<"handle=dup.test">>)} of
                {nomatch, nomatch, nomatch, nomatch, nomatch, nomatch, nomatch} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\"}">>};
                {{_, _}, _, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{}">>};
                {_, {_, _}, _, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":">>};
                {_, _, {_, _}, _, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<>>};
                {_, _, _, {_, _}, _, _, _} ->
                    {<<"200 OK">>, <<"application/json">>, <<255, 254, 0>>};
                {_, _, _, _, {_, _}, _, _} ->
                    {<<"200 OK">>, <<"text/html">>, <<"<html>bad</html>">>};
                {_, _, _, _, _, {_, _}, _} ->
                    {<<"200 OK">>, <<"application/json; charset=utf-8">>, <<"{\"did\":\"did:plc:alice\"}">>};
                {_, _, _, _, _, _, {_, _}} ->
                    {<<"200 OK">>, <<"application/json">>, <<"{\"did\":\"did:plc:alice\",\"did\":\"did:plc:bob\"}">>}
            end;
        {_, _, _, _, {0, _}} ->
            case binary:match(Path, <<"did=did%3Aplc%3Abadct">>) of
                nomatch ->
                    {<<"200 OK">>, <<"application/vnd.ipld.car">>, <<1, 2, 3, 4>>};
                _ ->
                    {<<"200 OK">>, <<"text/plain">>, <<1, 2, 3, 4>>}
            end;
        _ ->
            {<<"404 Not Found">>, <<"application/json">>, <<"{\"error\":\"NotFound\",\"message\":\"unknown\"}">>}
    end.
