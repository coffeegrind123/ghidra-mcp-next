# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""jni_natives: descriptors, C types, JNI name mangling, tables. No JVM."""

from __future__ import annotations

import pytest
from re_mcp_ghidra import jni_natives as jn


@pytest.mark.parametrize(
    "text",
    ["()V", "(J)I", "(J[B)Ljava/lang/String;", "([[Ljava/lang/Object;Z)[J", "(Lorg/a$B;)V"],
)
def test_descriptors(text):
    assert jn.is_descriptor(text)


@pytest.mark.parametrize("text", ["", "()", "(Q)V", "(J", "()Ljava/lang/String", "(L;)V", "V"])
def test_not_descriptors(text):
    assert not jn.is_descriptor(text)


def test_parse_descriptor_maps_jni_types():
    ret, args = jn.parse_descriptor(
        "(ZBCSIJFD[I[[ILjava/lang/String;Ljava/lang/Class;Ljava/lang/Throwable;Lx/Y;[Lx/Y;)V"
    )
    assert ret == "void"
    assert args == [
        "jboolean", "jbyte", "jchar", "jshort", "jint", "jlong", "jfloat", "jdouble",
        "jintArray", "jobjectArray", "jstring", "jclass", "jthrowable", "jobject",
        "jobjectArray",
    ]  # fmt: skip
    assert jn.parse_descriptor("()[B") == ("jbyteArray", [])
    with pytest.raises(ValueError):
        jn.parse_descriptor("(Q)V")


def test_every_type_used_is_defined():
    used = {"jboolean", "jbyte", "jchar", "jshort", "jint", "jlong", "jfloat", "jdouble"}
    assert used == set(jn.SCALAR_TYPEDEFS)
    for field in ["[Z", "[B", "[C", "[S", "[I", "[J", "[F", "[D", "[Lx;", "Lx;"]:
        assert jn.jni_type(field) in jn.REFERENCE_TYPES


def test_function_table_follows_the_spec():
    # JNI specification, "Interface Function Table" indices.
    t = jn.JNI_FUNCTIONS
    assert t[:4] == ["reserved0", "reserved1", "reserved2", "reserved3"]
    assert (t[4], t[6], t[215], t[216], t[228], t[232]) == (
        "GetVersion",
        "FindClass",
        "RegisterNatives",
        "UnregisterNatives",
        "ExceptionCheck",
        "GetObjectRefType",
    )
    assert len(t) == len(set(t))


@pytest.mark.parametrize(
    ("cls", "method", "sig", "name"),
    [
        ("org/conscrypt/NativeCrypto", "EVP_PKEY_new", None,
         "Java_org_conscrypt_NativeCrypto_EVP_1PKEY_1new"),
        ("a/b/C", "f", "(I[Ljava/lang/String;)V", "Java_a_b_C_f__I_3Ljava_lang_String_2"),
        ("com/x/Outer$Inner", "run", None, "Java_com_x_Outer_00024Inner_run"),
        ("p/Q", "mé", None, "Java_p_Q_m_000e9"),
    ],
)  # fmt: skip
def test_java_names(cls, method, sig, name):
    assert jn.java_name(cls, method, sig) == name


def test_class_names():
    assert jn.class_name("org/conscrypt/NativeCrypto") == "org/conscrypt/NativeCrypto"
    assert jn.class_name("Lcom/facebook/jni/NativeRunnable;") == "com/facebook/jni/NativeRunnable"
    assert jn.class_name("com/facebook/jni/HybridData$Destructor")
    for text in ["String", "hello world", "a//b", "(J)V", "/a/b", "a/b/"]:
        assert jn.class_name(text) is None, text


def _e(addr: int, name: str = "m", sig: str = "()V") -> jn.Entry:
    return jn.Entry(addr, name, sig, 0x1000)


def test_tables_split_on_gaps_and_on_referenced_entries():
    stride = 24
    entries = [_e(0x100 + i * stride) for i in range(5)] + [_e(0x400), _e(0x400 + stride)]
    # 0x148 is referenced by code: a second array right after the first.
    got = jn.tables(entries, {0x100, 0x148, 0x400}, stride)
    assert [(t.address, len(t.entries)) for t in got] == [(0x100, 3), (0x148, 2), (0x400, 2)]


def test_overloads_get_the_long_name():
    entries = [_e(0, "f", "(I)V"), _e(24, "f", "(J)V"), _e(48, "g", "()V")]
    assert jn.names_for(entries, "a/B") == [
        "Java_a_B_f__I",
        "Java_a_B_f__J",
        "Java_a_B_g",
    ]


def test_descriptor_regex_finds_nul_bounded_strings():
    data = b"\0(J)V\0junk(\0([BI)J\0"
    found = [m.group() for m in jn.DESCRIPTOR.finditer(data)]
    assert found == [b"(J)V", b"([BI)J"]
