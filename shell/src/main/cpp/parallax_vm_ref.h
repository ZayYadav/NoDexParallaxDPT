#ifndef PARALLAX_VM_REF_H
#define PARALLAX_VM_REF_H

#include <jni.h>

// Stage-3 reference VM. Isolated from PVM2/PVM4: own asset, own magic, own interpreter.
void loadRefVm(JNIEnv *env);
jobject highValueVmRefHvu(JNIEnv *env, jclass, jint methodId, jobjectArray args);

// Captured from combineDexElements so app classes resolve through the real app loader.
void refVmSetClassLoader(JNIEnv *env, jobject loader);

#endif // PARALLAX_VM_REF_H
