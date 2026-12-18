%% SPDX-FileCopyrightText: 2026 barineco
%% SPDX-License-Identifier: MIT

-module(public_surface_ffi).
-export([run_negative_fixture/0]).

run_negative_fixture() ->
    {ok, Cwd} = file:get_cwd(),
    PkgDir = case filelib:is_dir(filename:join([Cwd, "test", "negative"])) of
        true -> Cwd;
        false -> filename:join([Cwd, "packages", "gleam"])
    end,
    SrcFile = filename:join([PkgDir, "test", "negative", "call_typed_removed.gleam.fixture"]),
    TmpBase = filename:join([PkgDir, ".tmp-gleam-neg-" ++ integer_to_list(erlang:unique_integer([positive]))]),
    TmpSrcDir = filename:join([TmpBase, "src"]),
    ok = filelib:ensure_dir(filename:join([TmpSrcDir, "placeholder"])),
    try
        {ok, SrcBytes} = file:read_file(SrcFile),
        ok = file:write_file(filename:join([TmpSrcDir, "call_typed_removed.gleam"]), SrcBytes),
        ManifestPath = filename:join([PkgDir, "manifest.toml"]),
        case file:read_file(ManifestPath) of
            {ok, ManifestBytes} -> ok = file:write_file(filename:join([TmpBase, "manifest.toml"]), ManifestBytes);
            _ -> ok
        end,
        Toml = iolist_to_binary([
            "name = \"negative_check\"\n",
            "version = \"0.1.0\"\n",
            "target = \"erlang\"\n\n",
            "[dependencies]\n",
            "gleam_stdlib = \">= 1.0.0 and < 2.0.0\"\n",
            "neco_atproto = { path = \"", PkgDir, "\" }\n"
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
