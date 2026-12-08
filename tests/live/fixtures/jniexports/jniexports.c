/* Fixture for apply_jni_natives(exports=true): a JNI library linked by name. It
 * exports Java_* functions (no RegisterNatives) and a JNI_OnLoad that gets its env
 * from (*vm)->GetEnv, with jni.h's C layouts. Built by .github/workflows/fixtures.yml
 * for x86-64 and AArch64 (clang + lld, no C library; stripped), then committed.
 *
 *   Java_com_example_Counter_add            short form: (env, this) + analysis' rest
 *   Java_com_example_Counter_find__ILjava_lang_String_2
 *   Java_com_example_Counter_find__J        overloads: every argument from the name
 *   Java_com_example_Counter__1reset        "_reset": _1 is an escaped underscore
 *   JNI_OnLoad / JNI_OnUnload               (JavaVM *vm, void *reserved), env local
 */

typedef void *jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef int jint;
typedef long long jlong;

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
struct JNINativeInterface_ {
    void *reserved[6];
    jclass (*FindClass)(JNIEnv *env, const char *name); /* index 6 */
    void *more[14];
    jobject (*NewGlobalRef)(JNIEnv *env, jobject obj); /* index 21 */
    void *more2[142];
    jint (*GetStringUTFLength)(JNIEnv *env, jstring s); /* index 168 */
};

struct JNIInvokeInterface_;
typedef const struct JNIInvokeInterface_ *JavaVM;
struct JNIInvokeInterface_ {
    void *reserved[3];
    jint (*DestroyJavaVM)(JavaVM *vm);
    jint (*AttachCurrentThread)(JavaVM *vm, void **penv, void *args);
    jint (*DetachCurrentThread)(JavaVM *vm);
    jint (*GetEnv)(JavaVM *vm, void **penv, jint version); /* index 6 */
};

#define EXPORT __attribute__((visibility("default"), noinline))

static jclass g_counter;

EXPORT jlong Java_com_example_Counter_add(JNIEnv *env, jobject self, jlong a, jlong b) {
    return a + b + (env != 0);
}

EXPORT jint Java_com_example_Counter_find__ILjava_lang_String_2(
    JNIEnv *env, jobject self, jint from, jstring what) {
    return from + (*env)->GetStringUTFLength(env, what);
}

EXPORT jint Java_com_example_Counter_find__J(JNIEnv *env, jobject self, jlong key) {
    return (jint)(key >> 3);
}

EXPORT void Java_com_example_Counter__1reset(JNIEnv *env, jclass cls) {
    g_counter = (*env)->NewGlobalRef(env, cls);
}

EXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, 0x00010006) != 0) {
        return -1;
    }
    jclass cls = (*env)->FindClass(env, "com/example/Counter");
    if (cls == 0) {
        return -1;
    }
    g_counter = (*env)->NewGlobalRef(env, cls);
    return 0x00010006;
}

EXPORT void JNI_OnUnload(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->AttachCurrentThread(vm, (void **)&env, 0) == 0) {
        g_counter = (*env)->NewGlobalRef(env, g_counter);
    }
}
