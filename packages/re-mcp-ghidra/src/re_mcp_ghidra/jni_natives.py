# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""JNI RegisterNatives tables: descriptors, C types, names. Bootstrap-safe (no Ghidra).

A library that registers its native methods with RegisterNatives exports no
Java_* symbols, only JNI_OnLoad. Its methods sit in arrays of JNINativeMethod
{const char *name; const char *signature; void *fnPtr}. find_jni_natives finds
those arrays in memory; this module holds the parts that need no Ghidra:
parsing a method descriptor, mapping it to JNI's C types, the JNI spec's name
mangling, telling a class name from other strings, and splitting entries into
tables.

Measured (design.md "JNI natives"): Conscrypt 2.5.3 (arm64 and armv7), SQLCipher
4.6.1, Yoga 1.19.0 and fbjni 0.6.0 export no Java_ symbol; the scan found every
method their sources register (288, 288, 32, 92, 3) and nothing else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_TYPE = r"\[*(?:[ZBCSIJFD]|L[A-Za-z0-9_$/]+;)"
# A method descriptor: (argument types) return type (JVMS 4.3.3).
DESCRIPTOR = re.compile(rb"\((?:%s)*\)(?:V|%s)" % (_TYPE.encode(), _TYPE.encode()))
IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_CLASS = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:/[A-Za-z_$][A-Za-z0-9_$]*)+")
_ONE_TYPE = re.compile(_TYPE)

_PRIMITIVE = {
    "Z": "jboolean",
    "B": "jbyte",
    "C": "jchar",
    "S": "jshort",
    "I": "jint",
    "J": "jlong",
    "F": "jfloat",
    "D": "jdouble",
}
_SPECIAL_CLASS = {
    "java/lang/String": "jstring",
    "java/lang/Class": "jclass",
    "java/lang/Throwable": "jthrowable",
}

# C typedefs find_jni_natives' apply step defines (jni.h's, for an LP64 or ILP32
# target alike: jlong is 64-bit, jint 32-bit everywhere).
SCALAR_TYPEDEFS = {
    "jboolean": "uchar",
    "jbyte": "sbyte",
    "jchar": "ushort",
    "jshort": "short",
    "jint": "int",
    "jlong": "longlong",
    "jfloat": "float",
    "jdouble": "double",
}
REFERENCE_TYPES = [
    "jobject",
    "jclass",
    "jstring",
    "jthrowable",
    "jarray",
    "jobjectArray",
    *[f"{t}Array" for t in _PRIMITIVE.values()],
]

# The JNI function table (JNINativeInterface_), in the specification's order:
# index 6 is FindClass, 215 RegisterNatives, 232 GetObjectRefType.
JNI_FUNCTIONS = [
    "reserved0",
    "reserved1",
    "reserved2",
    "reserved3",
    "GetVersion",
    "DefineClass",
    "FindClass",
    "FromReflectedMethod",
    "FromReflectedField",
    "ToReflectedMethod",
    "GetSuperclass",
    "IsAssignableFrom",
    "ToReflectedField",
    "Throw",
    "ThrowNew",
    "ExceptionOccurred",
    "ExceptionDescribe",
    "ExceptionClear",
    "FatalError",
    "PushLocalFrame",
    "PopLocalFrame",
    "NewGlobalRef",
    "DeleteGlobalRef",
    "DeleteLocalRef",
    "IsSameObject",
    "NewLocalRef",
    "EnsureLocalCapacity",
    "AllocObject",
    "NewObject",
    "NewObjectV",
    "NewObjectA",
    "GetObjectClass",
    "IsInstanceOf",
    "GetMethodID",
    "CallObjectMethod",
    "CallObjectMethodV",
    "CallObjectMethodA",
    "CallBooleanMethod",
    "CallBooleanMethodV",
    "CallBooleanMethodA",
    "CallByteMethod",
    "CallByteMethodV",
    "CallByteMethodA",
    "CallCharMethod",
    "CallCharMethodV",
    "CallCharMethodA",
    "CallShortMethod",
    "CallShortMethodV",
    "CallShortMethodA",
    "CallIntMethod",
    "CallIntMethodV",
    "CallIntMethodA",
    "CallLongMethod",
    "CallLongMethodV",
    "CallLongMethodA",
    "CallFloatMethod",
    "CallFloatMethodV",
    "CallFloatMethodA",
    "CallDoubleMethod",
    "CallDoubleMethodV",
    "CallDoubleMethodA",
    "CallVoidMethod",
    "CallVoidMethodV",
    "CallVoidMethodA",
    "CallNonvirtualObjectMethod",
    "CallNonvirtualObjectMethodV",
    "CallNonvirtualObjectMethodA",
    "CallNonvirtualBooleanMethod",
    "CallNonvirtualBooleanMethodV",
    "CallNonvirtualBooleanMethodA",
    "CallNonvirtualByteMethod",
    "CallNonvirtualByteMethodV",
    "CallNonvirtualByteMethodA",
    "CallNonvirtualCharMethod",
    "CallNonvirtualCharMethodV",
    "CallNonvirtualCharMethodA",
    "CallNonvirtualShortMethod",
    "CallNonvirtualShortMethodV",
    "CallNonvirtualShortMethodA",
    "CallNonvirtualIntMethod",
    "CallNonvirtualIntMethodV",
    "CallNonvirtualIntMethodA",
    "CallNonvirtualLongMethod",
    "CallNonvirtualLongMethodV",
    "CallNonvirtualLongMethodA",
    "CallNonvirtualFloatMethod",
    "CallNonvirtualFloatMethodV",
    "CallNonvirtualFloatMethodA",
    "CallNonvirtualDoubleMethod",
    "CallNonvirtualDoubleMethodV",
    "CallNonvirtualDoubleMethodA",
    "CallNonvirtualVoidMethod",
    "CallNonvirtualVoidMethodV",
    "CallNonvirtualVoidMethodA",
    "GetFieldID",
    "GetObjectField",
    "GetBooleanField",
    "GetByteField",
    "GetCharField",
    "GetShortField",
    "GetIntField",
    "GetLongField",
    "GetFloatField",
    "GetDoubleField",
    "SetObjectField",
    "SetBooleanField",
    "SetByteField",
    "SetCharField",
    "SetShortField",
    "SetIntField",
    "SetLongField",
    "SetFloatField",
    "SetDoubleField",
    "GetStaticMethodID",
    "CallStaticObjectMethod",
    "CallStaticObjectMethodV",
    "CallStaticObjectMethodA",
    "CallStaticBooleanMethod",
    "CallStaticBooleanMethodV",
    "CallStaticBooleanMethodA",
    "CallStaticByteMethod",
    "CallStaticByteMethodV",
    "CallStaticByteMethodA",
    "CallStaticCharMethod",
    "CallStaticCharMethodV",
    "CallStaticCharMethodA",
    "CallStaticShortMethod",
    "CallStaticShortMethodV",
    "CallStaticShortMethodA",
    "CallStaticIntMethod",
    "CallStaticIntMethodV",
    "CallStaticIntMethodA",
    "CallStaticLongMethod",
    "CallStaticLongMethodV",
    "CallStaticLongMethodA",
    "CallStaticFloatMethod",
    "CallStaticFloatMethodV",
    "CallStaticFloatMethodA",
    "CallStaticDoubleMethod",
    "CallStaticDoubleMethodV",
    "CallStaticDoubleMethodA",
    "CallStaticVoidMethod",
    "CallStaticVoidMethodV",
    "CallStaticVoidMethodA",
    "GetStaticFieldID",
    "GetStaticObjectField",
    "GetStaticBooleanField",
    "GetStaticByteField",
    "GetStaticCharField",
    "GetStaticShortField",
    "GetStaticIntField",
    "GetStaticLongField",
    "GetStaticFloatField",
    "GetStaticDoubleField",
    "SetStaticObjectField",
    "SetStaticBooleanField",
    "SetStaticByteField",
    "SetStaticCharField",
    "SetStaticShortField",
    "SetStaticIntField",
    "SetStaticLongField",
    "SetStaticFloatField",
    "SetStaticDoubleField",
    "NewString",
    "GetStringLength",
    "GetStringChars",
    "ReleaseStringChars",
    "NewStringUTF",
    "GetStringUTFLength",
    "GetStringUTFChars",
    "ReleaseStringUTFChars",
    "GetArrayLength",
    "NewObjectArray",
    "GetObjectArrayElement",
    "SetObjectArrayElement",
    "NewBooleanArray",
    "NewByteArray",
    "NewCharArray",
    "NewShortArray",
    "NewIntArray",
    "NewLongArray",
    "NewFloatArray",
    "NewDoubleArray",
    "GetBooleanArrayElements",
    "GetByteArrayElements",
    "GetCharArrayElements",
    "GetShortArrayElements",
    "GetIntArrayElements",
    "GetLongArrayElements",
    "GetFloatArrayElements",
    "GetDoubleArrayElements",
    "ReleaseBooleanArrayElements",
    "ReleaseByteArrayElements",
    "ReleaseCharArrayElements",
    "ReleaseShortArrayElements",
    "ReleaseIntArrayElements",
    "ReleaseLongArrayElements",
    "ReleaseFloatArrayElements",
    "ReleaseDoubleArrayElements",
    "GetBooleanArrayRegion",
    "GetByteArrayRegion",
    "GetCharArrayRegion",
    "GetShortArrayRegion",
    "GetIntArrayRegion",
    "GetLongArrayRegion",
    "GetFloatArrayRegion",
    "GetDoubleArrayRegion",
    "SetBooleanArrayRegion",
    "SetByteArrayRegion",
    "SetCharArrayRegion",
    "SetShortArrayRegion",
    "SetIntArrayRegion",
    "SetLongArrayRegion",
    "SetFloatArrayRegion",
    "SetDoubleArrayRegion",
    "RegisterNatives",
    "UnregisterNatives",
    "MonitorEnter",
    "MonitorExit",
    "GetJavaVM",
    "GetStringRegion",
    "GetStringUTFRegion",
    "GetPrimitiveArrayCritical",
    "ReleasePrimitiveArrayCritical",
    "GetStringCritical",
    "ReleaseStringCritical",
    "NewWeakGlobalRef",
    "DeleteWeakGlobalRef",
    "ExceptionCheck",
    "NewDirectByteBuffer",
    "GetDirectBufferAddress",
    "GetDirectBufferCapacity",
    "GetObjectRefType",
    "GetModule",
    "IsVirtualThread",
]


@dataclass(frozen=True)
class Entry:
    """One JNINativeMethod: where it is and what it says."""

    address: int
    name: str
    signature: str
    function: int


@dataclass
class Table:
    address: int
    entries: list[Entry]


def is_descriptor(text: str) -> bool:
    return DESCRIPTOR.fullmatch(text.encode("latin-1", "replace")) is not None


def jni_type(field: str) -> str:
    """The C type JNI uses for one field descriptor (Z -> jboolean, [I -> jintArray)."""
    if field in _PRIMITIVE:
        return _PRIMITIVE[field]
    if field.startswith("["):
        inner = field[1:]
        return f"{_PRIMITIVE[inner]}Array" if inner in _PRIMITIVE else "jobjectArray"
    return _SPECIAL_CLASS.get(field[1:-1], "jobject")


def parse_descriptor(signature: str) -> tuple[str, list[str]]:
    """(return C type, argument C types) of a method descriptor."""
    if not is_descriptor(signature):
        raise ValueError(f"not a method descriptor: {signature!r}")
    close = signature.index(")")
    args = [jni_type(m.group()) for m in _ONE_TYPE.finditer(signature[1:close])]
    ret = signature[close + 1 :]
    return ("void" if ret == "V" else jni_type(ret)), args


def class_name(text: str) -> str | None:
    """'a/b/C' or 'La/b/C;' -> 'a/b/C'; anything else -> None."""
    if text.startswith("L") and text.endswith(";"):
        text = text[1:-1]
    return text if _CLASS.fullmatch(text) else None


def _mangle(text: str) -> str:
    """JNI spec "Resolving Native Method Names": escape, then / becomes _."""
    out = []
    for ch in text:
        if ch == "/":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif ch.isascii() and ch.isalnum():
            out.append(ch)
        else:
            out.append(f"_0{ord(ch):04x}")
    return "".join(out)


def java_name(cls: str, method: str, signature: str | None = None) -> str:
    """Java_<class>_<method>, or the long form with __<arguments> for an overload."""
    name = f"Java_{_mangle(cls)}_{_mangle(method)}"
    if signature is not None:
        name += "__" + _mangle(signature[1 : signature.index(")")])
    return name


def tables(entries: list[Entry], referenced: set[int], stride: int) -> list[Table]:
    """Split entries into tables: a table runs while entries are *stride* apart, and
    a new one starts at any entry code refers to (two arrays can be adjacent)."""
    out: list[Table] = []
    for e in sorted(entries, key=lambda e: e.address):
        last = out[-1].entries[-1] if out else None
        if last is not None and e.address == last.address + stride and e.address not in referenced:
            out[-1].entries.append(e)
        else:
            out.append(Table(e.address, [e]))
    return out


def names_for(table_entries: list[Entry], cls: str) -> list[str]:
    """Java_ names for one class's methods; overloads (a name used twice) get the long form."""
    counts: dict[str, int] = {}
    for e in table_entries:
        counts[e.name] = counts.get(e.name, 0) + 1
    return [
        java_name(cls, e.name, e.signature if counts[e.name] > 1 else None) for e in table_entries
    ]
