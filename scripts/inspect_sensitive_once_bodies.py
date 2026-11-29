# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind native Once protocol facts to reviewed Rust 1.100 implementations."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

from resolve_sensitive_stack_calls import SYMBOL, arguments, operand
from sensitive_stack_symbols import origin

# Each digest covers the complete protocol body, including claim, wait,
# callback, completion and unwind paths. Metadata/attribute references and local
# spelling are excluded; the model does not rely on their extra restrictions.
# Instructions, constants, operand bindings and call identities remain pinned.
# Unknown compiler bodies reject;
# these facts never replace a machine frame or remove a call edge.
REVIEWED_ONCE_BODIES = {
    ('x86_64-unknown-linux-gnu', 'futex', 3): '2bd5aae1c0cf59f6cad1a3cc942d641bfccbe321c3edbf3cc6440bca81348efb',
    ('i686-linux-android', 'futex', 3): 'e9639acec8e21b41e80cb00ddb996aa251212352c3176e902f6b08635439de89',
    ('aarch64-apple-ios-sim', 'queue', 3): '26c5a6345ab9e3bc43cb278d26a31a500de70457fe895c4c99eacff51eef7fa5',
    ('x86_64-apple-ios', 'queue', 3): 'afcfbd7308acbe65746d0aa479f4c14b36b933478cce0beada473b0f2ec3f061',
    ('x86_64-apple-darwin', 'queue', 3): '3c561025d615f5c509e8176e86b587cc261b0880ebd14ddca26feb7d86503001',
    ('armv7-linux-androideabi', 'futex', 3): '077ce0b8e5b81e4c50b5063702ae43a8a5be607f0f518467956073b3f4f2d08e',
    ('x86_64-linux-android', 'futex', 3): 'a97c5610078004f03bab6e1fbdccbf0664d2145412b0ea2bed021e0b138f1432',
    ('aarch64-apple-ios', 'queue', 3): 'b850caf8fb7d8d051ebc850adbb7f969eef13625db2df8c84c2d74a07acf87b2',
    ('aarch64-linux-android', 'futex', 3): '447365c2e446c348ecf152d2c4df3a18b4df4c634a618ba5e5b467f13683d364',
    ('aarch64-apple-ios', 'queue', 5): 'fb1f62ec2fa99977d0a7c7552358cad72525afe570a82ffb4a1ccb5d443f6553',
    ('aarch64-apple-ios-sim', 'queue', 5): '3f12c93dc8fbbae803d8ad2bfc471ff1cc6ccc1db14c2866607159eaa8404abd',
    ('aarch64-linux-android', 'futex', 5): 'acb16681f40118c547a49f5d49d3c9877791468ff64b12aa266e7fede057a97d',
    ('armv7-linux-androideabi', 'futex', 5): 'dfca41f2a14506181281094bbd9ac1da72f38380fac5fb081b1dd2a9ca51c3ac',
    ('i686-linux-android', 'futex', 5): 'd4fa722044eed50d5f3231b292aece356d94ca998ea9ac0ebb1837821515047a',
    ('x86_64-apple-darwin', 'queue', 5): 'a5dc1066735c01b06a9cbdcada48bda240a135d1d2e1e921311d5a357f5b0315',
    ('x86_64-apple-ios', 'queue', 5): '0a74b0bd87ebaa6434ab02dc03ee804abacbfde0226ff2eda7106ec9604e6b50',
    ('x86_64-linux-android', 'futex', 5): 'd96dc86b7e6bc727f3c9dab5ba73ff2792a3ce24447a911b4682d5c6dc314d38',
    ('aarch64-apple-darwin', 'queue', 3): 'caf07c1bbaf042d902e6e4849e13595bab3940494228acd5b9093e1b112dc86a',
    ('aarch64-apple-darwin', 'queue', 5): 'bf6b1ae83974c1dd21d93d0d24372b755ea8e2d9db227171b4370bb265216e83',
    ('aarch64-unknown-linux-gnu', 'futex', 3): '85588f6a7170ca7fcd4e5e61e60cfc34552dc5eea312f64fb8b0d98a9b9ba903',
    ('aarch64-unknown-linux-gnu', 'futex', 5): 'fa47c54ff5c0eddff82a6044f5c89f08604e5868e4173202981e16dc089870ab',
    ('x86_64-unknown-linux-gnu', 'futex', 5): '70f2576620f34ad665d5cefcd8519f412e80824427cfafcf4c750fde38e6d7e6',
    ('x86_64-pc-windows-msvc', 'futex', 3): 'd3fa63392bd22d83fcbcacea39744da36aa17907fc9f37b1db29372da903bc65',
    ('x86_64-pc-windows-msvc', 'futex', 5): '49ccfbe4b66296ef43ba1c0833671d8758d94a8bdf85ec1b15d513b5b22e4638',
}
REVIEWED_RUST_PERSONALITIES = {
    'aarch64-apple-ios': {'052cf152275280ebdf8be05451b67e6a849be8a3e847ab1142b4785c64bd30e4', '7ab0a0d927bdf5793d88f480be0d25238ed1371800ffbf81054da468e654f839'},
    'aarch64-apple-ios-sim': {'0a6067cfe054c0f239a43ffb23c54b0dd0e55efe8312de6007dc5247929eb8d3',
                              '7276eb63280894fa5c9f20d0d7bc47741e6015f9594858459f56a4c9d7b521f5'},
    'aarch64-linux-android': {'b0d5a4d4784af9096e5aad7eba963ea2b7d81af084b04d0b87aac6ff7dd83af0', '89b30209e19e54e21f83b7f079a99bed4b1a6c33725e22f44fd13f71ddf5dd05'},
    'armv7-linux-androideabi': {'1fe7ecae6da41476915bcf50ca2e65d98c4bd54c2ed7a848a527b2e3682a650d',
                              '1a69e48367dcff2b7b41fc511d99135bcaa8d37466855d1f6cb7b90695cd9275'},
    'i686-linux-android': {'78fb3aa0e35fc50d67f054c954ee569034b1dbbfabfa2b65665cbc8affbdfad2',
                           'dcf001e2d8b3a6c7d0a0539003f709e8b911408977c2b5b2d0fa031eeaa940cb'},
    'x86_64-apple-darwin': {'737f7e3c832214050c47ea5bade377bc022856227c73bcc3c148412e70b17f6e',
                            '76a48cbf2ac56aefbc1cc2598c1887bcb6671fb7f5a5c22b75c0b030c99988d9'},
    'x86_64-apple-ios': {'5ca655cb69c370b55855e3ba42870c85bbe0c83994bbed82f19d4472cf9e4bed',
                         '280982f2f8c3419442a7d1f9744afeafff570e847f78bd495fedf0b2fefaccec'},
    'x86_64-linux-android': {'68721c1938c89d37dae407f82d935e10025f7dd31acb0a71a8427ecc03d471f1',
                             'ebc07b6b0475710d70f8e69a1ace74253b28c06ab61a9e5228ad61f120bd741d'},
    'aarch64-apple-darwin': {'4d131db9702be95e0cfd614fdbbe96beb28bd6f4d00a4db4a365bda4eb1d03de',
                             '1a817e61aa805b9905011c2e75e2109709bce0c7bb2a0106156207f6f6d71d28'},
    'aarch64-unknown-linux-gnu': {'2b5e8f377ce37b3d532d1a3412a47f693cfc6e119f521f4784be2c239e03fbac',
                                 '7e2141c422b2ad0b2861bf24a5928b4d7206da17e140970a9547a1fba4ae4444'},
    'x86_64-unknown-linux-gnu': {'4f30844757fd11f10489835d699d1c5998e8957bc574008f5d6a2609ac14d4cd',
                                 '021b646a64f3c6798788f90c44e8006c9782c04688af8c845627d3c5b62a17fa'},
}
REVIEWED_QUEUE_DROPS = {
    'aarch64-apple-ios': {'5b01cff685ea6377b2682dd71ffad50867b2221183f3ff05dd2d5b342f0547cd', '849894eabaa3cd066f2f04d6e57953e359727105851d11291198927095f04adb'},
    'aarch64-apple-ios-sim': {'df7004a1abd93bb84131a15c3ffaaf3ba82c52a4be86b6f3017cfb061b8d5bef',
                              '30c10147c24ac9cb04e5a2c76a403a545be74556dc3ebfa6eafa02cd3b38c993'},
    'x86_64-apple-darwin': {'214e61fbeb68fc02541b73a26d5e820459ed273f78ea6a47783310c499d92140',
                             '1ab911195b0199c7c2ae235ef00cfb5a57be6f525ac8b266fa2d024edb4850a7'},
    'x86_64-apple-ios': {'9c289ef7b71908195fd51724bb3b0ea5e71b65ce7811777588cd8d6ded7815f4',
                          'd8d5ac978d3d58f1d2d42acf658bef07f29e53bbf58ef0057241daa7e614bad0'},
    'aarch64-apple-darwin': {'a78d5f96da1c8cbbdf509c0f463672d6ab8f50e625b59d961953e9bd2803d57c',
                             '421dcc87aa274d00cfe3130a11e5ac99c5b02f5ff47750bddf1d56cc3b678814'},
}


def model_target(target: str | None) -> str | None:
    # Deployment versions are LLVM spellings, rather than distinct Rust
    # targets. Exact target-specific protocol bodies remain pinned below.
    if target is None:
        return None
    darwin = re.fullmatch(r'(arm64|x86_64)-apple-macosx\d+(?:\.\d+)*', target)
    if darwin:
        return ('aarch64' if darwin[1] == 'arm64' else darwin[1]) + '-apple-darwin'
    ios = re.fullmatch(r'(arm64|x86_64)-apple-ios\d+(?:\.\d+)*(-simulator)?', target)
    if ios:
        if ios[1] == 'x86_64':
            return 'x86_64-apple-ios' if ios[2] else target
        return 'aarch64-apple-ios-sim' if ios[2] else 'aarch64-apple-ios'
    android = {'aarch64-unknown-linux-android': 'aarch64-linux-android',
               'arm-none-linux-android': 'armv7-linux-androideabi',
               'i686-unknown-linux-android': 'i686-linux-android',
               'x86_64-unknown-linux-android': 'x86_64-linux-android'}
    return android.get(target, target)


def body_key(header: str, body: str) -> str:
    names = {operand(arg): f'p{index}' for index, arg in enumerate(arguments(header)) if operand(arg)}
    source = re.sub(r'\$module\$\d+', '', body)
    source = re.sub(r', ![\w.-]+ !\d+', '', source)
    source = re.sub(r' #[0-9]+\b', '', source)
    source = re.sub(r'(@llvm\.experimental\.noalias\.scope\.decl\(metadata )!\d+\b',
                    r'\g<1>!0', source)

    def local(match):
        name = match[0]
        if name not in names:
            names[name] = f'v{len(names)}'
        return '%' + names[name]

    lines = []
    for raw in source.splitlines():
        line = raw.split(';', 1)[0].strip()
        if line:
            line = re.sub(rf'^({SYMBOL}):', r'%\1:', line)
            lines.append(' '.join(re.sub(rf'%{SYMBOL}', local, line).split()))
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest()


def external_bindings_match(callbacks, body: str) -> bool:
    for name in re.findall(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', body):
        canonical = re.sub(r'\$module\$\d+', '', name)
        if origin(canonical) == 'external' and (
                name != canonical or name in callbacks.functions or name in callbacks.globals):
            return False
    return True


def personality_matches(callbacks, header: str, *, required: bool) -> bool:
    actual = re.search(rf'\bpersonality ptr @({SYMBOL})(?: |$)', header)
    if actual is None:
        return not required
    expected = '__CxxFrameHandler3' if callbacks.target == 'x86_64-pc-windows-msvc' else 'rust_eh_personality'
    if actual[1] != expected or expected in callbacks.globals:
        return False
    if expected in callbacks.functions:
        definition, body = callbacks.functions[expected]
        own_personality = re.search(rf'\bpersonality ptr @({SYMBOL})(?: |$)', definition)
        return (own_personality is not None and own_personality[1] == expected
                and body_key(definition, body) in REVIEWED_RUST_PERSONALITIES.get(model_target(callbacks.target), set())
                and external_bindings_match(callbacks, body))
    return True


@dataclass(frozen=True)
class OnceBody:
    state: str
    capture: str
    vtable: str
    completion: str
    callback: str
    callback_line: str
    poison_offset: int
    state_bytes: int
    kind: str


def native_once_body(callbacks, owner: str) -> OnceBody | None:
    source = callbacks.contexts.get(owner, owner).split('$module$', 1)[0]
    if origin(source) != 'std' or not source.endswith('4Once4call'):
        return None
    kind = 'futex' if '3sys4sync4once5futex' in source else 'queue' if '3sys4sync4once5queue' in source else None
    header, body = callbacks.functions[owner]
    params = arguments(header)
    expected = REVIEWED_ONCE_BODIES.get((model_target(callbacks.target), kind, len(params)))
    if expected is None or body_key(header, body) != expected:
        return None
    if not personality_matches(callbacks, header, required=True) or not external_bindings_match(callbacks, body):
        return None
    capture_index, vtable_index = (1, 2) if len(params) == 3 else (2, 3)
    selected = [operand(params[index]) for index in (0, capture_index, vtable_index)]
    if any(value is None for value in selected):
        return None
    calls = [(line.strip(), match[1]) for line in body.splitlines()
             if (match := re.search(rf'\b(?:call|invoke)\b[^@]*?(%{SYMBOL})\(', line))]
    if len(calls) != 1:
        return None
    line, callback = calls[0]
    args = arguments(line)
    if len(args) != 2 or operand(args[0]) != selected[1]:
        return None
    completion = operand(args[1])
    if completion is None:
        return None
    direct = set(re.findall(rf'\b(?:call|invoke)\b[^@\n]*@({SYMBOL})\(', body))
    if kind == 'queue':
        drops = {name for name in direct if '11WaiterQueue' in name and name.endswith('4drop')}
        if len(drops) != 1:
            return None
        for name in drops:
            if (name not in callbacks.functions
                    or body_key(*callbacks.functions[name]) not in REVIEWED_QUEUE_DROPS.get(model_target(callbacks.target), set())
                    or not external_bindings_match(callbacks, callbacks.functions[name][1])
                    or not personality_matches(callbacks, callbacks.functions[name][0], required=False)):
                return None
    return OnceBody(selected[0], selected[1], selected[2], completion, callback, line,
                    4 if kind == 'futex' else callbacks.pointer_bytes,
                    4 if kind == 'futex' else callbacks.pointer_bytes, kind)
