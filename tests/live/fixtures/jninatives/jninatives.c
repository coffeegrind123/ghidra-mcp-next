/* Fixture for find_jni_natives / apply_jni_natives: a JNI library that exports
 * only JNI_OnLoad and registers its natives with RegisterNatives. Built by
 * .github/workflows/fixtures.yml for x86-64 and ARMv7 Thumb (clang + lld, no C
 * library: the JNI types are declared here; stripped), then committed.
 *
 *   widget_methods  com/example/Widget   4 entries, "scale" overloaded
 *   codec_methods   Lcom/example/Codec;  2 entries, adjacent to widget_methods
 *                   in .data.rel.ro and registered by a different function
 *
 * No native is called directly, so only the tables point at them.
 */

typedef void *jobject;
typedef int jint;
typedef long long jlong;
typedef unsigned char jboolean;

typedef struct {
    const char *name;
    const char *signature;
    void *fnPtr;
} JNINativeMethod;

struct JNINativeInterface;
typedef const struct JNINativeInterface *JNIEnv;
struct JNINativeInterface {
    void *reserved[6];
    jobject (*FindClass)(JNIEnv *env, const char *name); /* index 6 */
    void *more[208];
    jint (*RegisterNatives)(JNIEnv *env, jobject cls, const JNINativeMethod *m, jint n); /* 215 */
};

typedef struct JavaVM_ *JavaVM;
struct JNIInvokeInterface {
    void *reserved[6];
    jint (*GetEnv)(JavaVM *vm, void **env, jint version); /* index 6 */
};
struct JavaVM_ {
    const struct JNIInvokeInterface *functions;
};

#define EXPORT __attribute__((visibility("default")))
#define LOCAL static __attribute__((noinline, used))

LOCAL jint widget_width(JNIEnv *env, jobject self) { return 640 + (env != 0); }
LOCAL jlong widget_scale_int(JNIEnv *env, jobject self, jint by) { return (jlong)by * 3; }
LOCAL jlong widget_scale_long(JNIEnv *env, jobject self, jlong by) { return by * 5; }
LOCAL jboolean widget_visible(JNIEnv *env, jobject self, jobject parent) { return parent != 0; }
LOCAL jint codec_encode(JNIEnv *env, jobject cls, jobject data) { return data != 0 ? 7 : 0; }
LOCAL void codec_reset(JNIEnv *env, jobject cls) { (void)env; }

static const JNINativeMethod widget_methods[] = {
    {"width", "()I", (void *)widget_width},
    {"scale", "(I)J", (void *)widget_scale_int},
    {"scale", "(J)J", (void *)widget_scale_long},
    {"visible", "(Lcom/example/View;)Z", (void *)widget_visible},
};

static const JNINativeMethod codec_methods[] = {
    {"encode", "([B)I", (void *)codec_encode},
    {"reset", "()V", (void *)codec_reset},
};

__attribute__((noinline)) static jint register_widget(JNIEnv *env) {
    jobject cls = (*env)->FindClass(env, "com/example/Widget");
    return (*env)->RegisterNatives(env, cls, widget_methods, 4);
}

__attribute__((noinline)) static jint register_codec(JNIEnv *env) {
    jobject cls = (*env)->FindClass(env, "Lcom/example/Codec;");
    return (*env)->RegisterNatives(env, cls, codec_methods, 2);
}

EXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->functions->GetEnv(vm, (void **)&env, 0x00010006) != 0) {
        return -1;
    }
    if (register_widget(env) != 0 || register_codec(env) != 0) {
        return -1;
    }
    return 0x00010006;
}
