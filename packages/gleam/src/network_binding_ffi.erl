-module(network_binding_ffi).
-export([instruction_digest/1,string_ends_with/2,string_drop_end/2,string_starts_with/2,list_length/1,getenv/1]).

instruction_digest(Instruction) ->
    binary:encode_hex(crypto:hash(sha256, term_to_binary(Instruction)), lowercase).

string_ends_with(Value, Suffix) ->
    SuffixSize = byte_size(Suffix),
    ValueSize = byte_size(Value),
    ValueSize >= SuffixSize andalso binary:part(Value, ValueSize - SuffixSize, SuffixSize) =:= Suffix.

string_drop_end(Value, Count) ->
    binary:part(Value, 0, byte_size(Value) - Count).

string_starts_with(Value, Prefix) ->
    PrefixSize = byte_size(Prefix),
    byte_size(Value) >= PrefixSize andalso binary:part(Value, 0, PrefixSize) =:= Prefix.

list_length(Values) -> length(Values).


getenv(Name) ->
    case os:getenv(binary_to_list(Name)) of
        false -> {error, nil};
        Value -> {ok, unicode:characters_to_binary(Value)}
    end.