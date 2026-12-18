%% SPDX-FileCopyrightText: 2026 barineco
%% SPDX-License-Identifier: MIT

-module(refresh_exchange_peer_ffi).
-export([start_scripted/2, stop_scripted/1, closed_port/0, run_visibility_fixture/1]).

closed_port() ->
    {ok, Listener} = gen_tcp:listen(0, [binary, {ip, {127, 0, 0, 1}}, {active, false}, {reuseaddr, true}]),
    {ok, Port} = inet:port(Listener),
    gen_tcp:close(Listener),
    Port.

start_scripted(Rounds, Mode) ->
    Parent = self(),
    Pid = spawn_link(fun() -> init(Parent, Rounds, Mode) end),
    receive
        {Pid, ready, Port} -> {Pid, Port}
    after 5000 ->
        error(peer_start_timeout)
    end.

stop_scripted(Pid) ->
    Pid ! {self(), stop},
    receive
        {Pid, Observed} -> Observed
    after 5000 ->
        error(peer_stop_timeout)
    end.

init(Parent, Rounds, Mode) ->
    {ok, Listener} = gen_tcp:listen(
        0, [binary, {ip, {127, 0, 0, 1}}, {active, false}, {reuseaddr, true}, {packet, raw}]
    ),
    {ok, Port} = inet:port(Listener),
    Parent ! {self(), ready, Port},
    Observed = loop(Listener, Rounds, 0, Mode, []),
    gen_tcp:close(Listener),
    receive
        {From, stop} -> From ! {self(), lists:reverse(Observed)}
    end.

loop(_Listener, 0, _Index, <<"drop_after_request">>, Acc) ->
    Acc;
loop(_Listener, 0, _Index, _Mode, Acc) ->
    Acc;
loop(Listener, Remaining, Index, Mode, Acc) ->
    {ok, Socket} = gen_tcp:accept(Listener, 30000),
    case Mode of
        <<"drop_after_request">> when Index =:= 0 ->
            {Acc1, _Closed} = handle_keepalive_pair(Socket, Listener, Acc),
            Acc1;
        _ ->
            {Method, Path, Auth, Body} = read_request(Socket, <<>>),
            {Status, ExtraHeaders, RespBody} = route(Mode, Index, Path, Body),
            RespSize = integer_to_binary(byte_size(RespBody)),
            Response = <<
                "HTTP/1.1 ", Status/binary,
                "\r\nContent-Type: application/json\r\nContent-Length: ", RespSize/binary,
                ExtraHeaders/binary,
                "\r\nConnection: close\r\n\r\n", RespBody/binary
            >>,
            gen_tcp:send(Socket, Response),
            gen_tcp:close(Socket),
            loop(Listener, Remaining - 1, Index + 1, Mode, [{Method, Path, Auth, Body} | Acc])
    end.

handle_keepalive_pair(Socket, Listener, Acc) ->
    {Method1, Path1, Auth1, Body1} = read_request(Socket, <<>>),
    RespBody1 = <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}">>,
    RespSize1 = integer_to_binary(byte_size(RespBody1)),
    Response1 = <<
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
        RespSize1/binary,
        "\r\nConnection: keep-alive\r\n\r\n",
        RespBody1/binary
    >>,
    gen_tcp:send(Socket, Response1),
    Acc1 = [{Method1, Path1, Auth1, Body1} | Acc],
    Acc2 = case try_read_request(Socket, 300) of
        {ok, Req2} ->
            gen_tcp:close(Socket),
            [Req2 | Acc1];
        closed_or_timeout ->
            gen_tcp:close(Socket),
            case gen_tcp:accept(Listener, 2000) of
                {ok, Socket2} ->
                    Req2 = read_request(Socket2, <<>>),
                    gen_tcp:close(Socket2),
                    [Req2 | Acc1];
                {error, _} ->
                    Acc1
            end
    end,
    Acc3 = case gen_tcp:accept(Listener, 200) of
        {ok, ExtraSock} ->
            case try_read_request(ExtraSock, 200) of
                {ok, ExtraReq} ->
                    gen_tcp:close(ExtraSock),
                    [ExtraReq | Acc2];
                closed_or_timeout ->
                    gen_tcp:close(ExtraSock),
                    Acc2
            end;
        {error, _} ->
            Acc2
    end,
    {Acc3, true}.

try_read_request(Socket, Timeout) ->
    try_read_request(Socket, <<>>, Timeout).

try_read_request(Socket, Buf, Timeout) ->
    case binary:match(Buf, <<"\r\n\r\n">>) of
        {Pos, 4} ->
            <<Head:Pos/binary, "\r\n\r\n", Rest/binary>> = Buf,
            Len = content_length(Head),
            Body = read_exact(Socket, Rest, Len),
            {Method, Path, Auth} = parse_head(Head),
            {ok, {Method, Path, Auth, Body}};
        nomatch ->
            case gen_tcp:recv(Socket, 0, Timeout) of
                {ok, Chunk} -> try_read_request(Socket, <<Buf/binary, Chunk/binary>>, Timeout);
                {error, _} -> closed_or_timeout
            end
    end.

read_request(Socket, Buf) ->
    case binary:match(Buf, <<"\r\n\r\n">>) of
        {Pos, 4} ->
            <<Head:Pos/binary, "\r\n\r\n", Rest/binary>> = Buf,
            Len = content_length(Head),
            Body = read_exact(Socket, Rest, Len),
            {Method, Path, Auth} = parse_head(Head),
            {Method, Path, Auth, Body};
        nomatch ->
            {ok, Chunk} = gen_tcp:recv(Socket, 0, 5000),
            read_request(Socket, <<Buf/binary, Chunk/binary>>)
    end.

parse_head(Head) ->
    Lines = binary:split(Head, <<"\r\n">>, [global]),
    [ReqLine | HeaderLines] = Lines,
    [Method, Path, _Proto] = binary:split(ReqLine, <<" ">>, [global]),
    Auth = find_auth(HeaderLines),
    {Method, Path, Auth}.

read_exact(_Socket, Buf, Len) when byte_size(Buf) >= Len ->
    <<Body:Len/binary, _/binary>> = Buf,
    Body;
read_exact(Socket, Buf, Len) ->
    {ok, Chunk} = gen_tcp:recv(Socket, 0, 5000),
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

route(<<"delete_and_missing">>, _Index, <<"/xrpc/com.atproto.server.createSession">>, _Body) ->
    {<<"200 OK">>, <<"">>, <<"{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}">>};
route(<<"delete_and_missing">>, _Index, <<"/xrpc/com.atproto.server.deleteSession">>, _Body) ->
    {<<"200 OK">>, <<"">>, <<"">>};
route(<<"retry_503">>, _Index, _Path, _Body) ->
    {<<"503 Service Unavailable">>, <<"\r\nRetry-After: 0">>, <<"{\"error\":\"UpstreamError\"}">>};
route(<<"server_500_502">>, 0, _Path, _Body) ->
    {<<"500 Internal Server Error">>, <<"">>, <<"{\"error\":\"InternalError\"}">>};
route(<<"server_500_502">>, _Index, _Path, _Body) ->
    {<<"502 Bad Gateway">>, <<"">>, <<"{\"error\":\"BadGateway\"}">>};
route(_Mode, _Index, _Path, _Body) ->
    {<<"404 Not Found">>, <<"">>, <<"{\"error\":\"NotFound\"}">>}.

run_visibility_fixture(Kind) ->
    {ok, Cwd} = file:get_cwd(),
    PkgDir = case filelib:is_dir(filename:join([Cwd, "fixtures"])) of
        true -> Cwd;
        false -> filename:join([Cwd, "packages", "gleam"])
    end,
    FixtureName = case Kind of
        <<"fail">> -> "visibility_fail";
        <<"ok">> -> "visibility_ok"
    end,
    SrcFile = filename:join([PkgDir, "fixtures", FixtureName, "src", FixtureName ++ ".gleam"]),
    TmpBase = filename:join([PkgDir, ".tmp-gleam-vis-" ++ integer_to_list(erlang:unique_integer([positive]))]),
    TmpSrcDir = filename:join([TmpBase, "src"]),
    ok = filelib:ensure_dir(filename:join([TmpSrcDir, "placeholder"])),
    try
        {ok, SrcBytes} = file:read_file(SrcFile),
        ok = file:write_file(filename:join([TmpSrcDir, FixtureName ++ ".gleam"]), SrcBytes),
        ManifestPath = filename:join([PkgDir, "manifest.toml"]),
        case file:read_file(ManifestPath) of
            {ok, ManifestBytes} -> ok = file:write_file(filename:join([TmpBase, "manifest.toml"]), ManifestBytes);
            _ -> ok
        end,
        ExtraDeps = case Kind of
            <<"ok">> -> <<"necoherence = \">= 0.4.0 and < 0.6.0\"\n">>;
            _ -> <<"">>
        end,
        Toml = iolist_to_binary([
            "name = \"", FixtureName, "\"\n",
            "version = \"0.1.0\"\n",
            "target = \"erlang\"\n\n",
            "[dependencies]\n",
            "gleam_stdlib = \">= 1.0.0 and < 2.0.0\"\n",
            "neco_atproto = { path = \"", PkgDir, "\" }\n",
            ExtraDeps
        ]),
        ok = file:write_file(filename:join([TmpBase, "gleam.toml"]), Toml),
        GleamExe = case os:find_executable("gleam") of
            false -> filename:join([os:getenv("HOME", ""), ".local", "bin", "gleam"]);
            Path -> Path
        end,
        SrcErlang = filename:join([PkgDir, "build", "dev", "erlang"]),
        case filelib:is_dir(SrcErlang) of
            true ->
                DepsPort = open_port(
                    {spawn_executable, GleamExe},
                    [{args, ["deps", "download"]}, {cd, TmpBase}, exit_status, stderr_to_stdout, binary]
                ),
                case collect_port(DepsPort, []) of
                    {0, _} ->
                        DstErlang = filename:join([TmpBase, "build", "dev", "erlang"]),
                        ok = copy_dir(SrcErlang, DstErlang);
                    _ ->
                        ok
                end;
            false ->
                ok
        end,
        Port = open_port(
            {spawn_executable, GleamExe},
            [{args, ["build", "--no-print-progress"]}, {cd, TmpBase}, exit_status, stderr_to_stdout, binary]
        ),
        collect_port(Port, [])
    after
        rm_rf(TmpBase)
    end.

copy_dir(Src, Dst) ->
    ok = filelib:ensure_dir(filename:join([Dst, "placeholder"])),
    {ok, Entries} = file:list_dir(Src),
    lists:foreach(
        fun(Entry) ->
            SrcPath = filename:join([Src, Entry]),
            DstPath = filename:join([Dst, Entry]),
            case filelib:is_dir(SrcPath) of
                true -> ok = copy_dir(SrcPath, DstPath);
                false -> {ok, _} = file:copy(SrcPath, DstPath)
            end
        end,
        Entries
    ),
    ok.

collect_port(Port, Acc) ->
    receive
        {Port, {data, Data}} ->
            collect_port(Port, [Data | Acc]);
        {Port, {exit_status, Status}} ->
            {Status, iolist_to_binary(lists:reverse(Acc))}
    after 60000 ->
        try port_close(Port) catch _:_ -> ok end,
        {124, <<"gleam build timed out">>}
    end.

rm_rf(Path) ->
    case file:read_link(Path) of
        {ok, _} ->
            file:delete(Path);
        _ ->
            case filelib:is_dir(Path) of
                true ->
                    case file:list_dir(Path) of
                        {ok, Entries} ->
                            lists:foreach(fun(E) -> rm_rf(filename:join([Path, E])) end, Entries),
                            file:del_dir(Path);
                        _ ->
                            ok
                    end;
                false ->
                    file:delete(Path)
            end
    end.
