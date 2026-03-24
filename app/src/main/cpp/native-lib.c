#include <jni.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <stdlib.h>
#include <android/log.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "md5.h"

#define TAG "SecEngine"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)

static int global_expected_guard = 0;

static int get_tracer_pid() {
    int tracer_pid = 0;
    FILE* fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                sscanf(line, "TracerPid: %d", &tracer_pid);
                break;
            }
        }
        fclose(fp);
    }
    return tracer_pid;
}

// 高效版守护线程：检查子进程存活 + 实时 TracerPid 探针
void* monitor_thread(void* arg) {
    if (global_expected_guard <= 0) return NULL;
    int status;
    while (1) {
        // 1. 检查守护进程存活状态
        if (waitpid(global_expected_guard, &status, WNOHANG) == global_expected_guard) {
            // LOGD("[!] 守护进程已死，自杀中...");
//            *(int*)0 = 0; // 硬崩溃
            exit(0);
        }

        // 2. 探针：如果 TracerPid 为 0，说明 PTRACE_ATTACH 失败或被脱掉
        int current_tracer = get_tracer_pid();
        if (current_tracer == 0) {
            // LOGD("[!] 检测到 TracerPid 为 0，环境不安全！");
            exit(0);
//            *(int*)0 = 1; // 硬崩溃
        } else if (current_tracer != global_expected_guard) {
             // LOGD("[!] 检测到非法调试器附加: PID = %d", current_tracer);
//             *(int*)0 = 2; // 被第三方调试器（如 IDA）附加，直接崩
            exit(0);
        }

        usleep(1000000); 
    }
    return NULL;
}

void __attribute__((constructor)) init_anti_debug() {
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        pid_t ppid = getppid();
        
        // 核心占坑
        if (ptrace(PTRACE_ATTACH, ppid, NULL, NULL) < 0) {
            // LOGD("[Guard] PTRACE_ATTACH 失败，退出守护");
            exit(0);
        }
        
        int status;
        while (waitpid(ppid, &status, WUNTRACED) > 0) {
            if (WIFSTOPPED(status)) {
                ptrace(PTRACE_CONT, ppid, NULL, NULL);
            } else if (WIFEXITED(status) || WIFSIGNALED(status)) {
                break;
            }
        }
        exit(0);
    } else if (child > 0) {
        global_expected_guard = (int)child;
        prctl(PR_SET_NAME, "kworker/u1:2", 0, 0, 0);
        
        pthread_t t;
        pthread_create(&t, NULL, monitor_thread, NULL);
        pthread_detach(t);
        // LOGD("[Service] 守护监控线程已启动，Target PID: %d", global_expected_guard);
    }
}

jstring n1(JNIEnv* env, jobject obj, jstring input) {
    if (input == NULL) return (*env)->NewStringUTF(env, "");
    
    // 强制检查调试状态
    int tracer = get_tracer_pid();
    if (tracer == 0 || tracer != global_expected_guard) {
        // LOGD("[!] 签名调用被拦截：非法调试环境 (Tracer: %d)", tracer);
        exit(0);
    }

    // --- 风控防御：双管齐下 防主动调用 RPC ---
    const char* real_salt = "fUck_y0u_hAckEr_tH1s_iS_fAk3_S4lT";
    const char* fake_salt = "x1a0f3n9";
    const char* target_salt = real_salt;
    
    // 1. Binder PID 跨进程校验
    int myPid = getpid();
    jclass binderClass = (*env)->FindClass(env, "android/os/Binder");
    jmethodID getCallingPidMethod = (*env)->GetStaticMethodID(env, binderClass, "getCallingPid", "()I");
    jint callingPid = (*env)->CallStaticIntMethod(env, binderClass, getCallingPidMethod);
    (*env)->DeleteLocalRef(env, binderClass); 

    // 2. 堆栈风控校验 (防本进程内短栈极简 RPC)
    jclass exceptionClass = (*env)->FindClass(env, "java/lang/Exception");
    jmethodID exceptionInit = (*env)->GetMethodID(env, exceptionClass, "<init>", "()V");
    jobject exceptionObj = (*env)->NewObject(env, exceptionClass, exceptionInit);

    jclass LOGClass = (*env)->FindClass(env, "android/util/Log");
    jmethodID getStackTraceMethod = (*env)->GetStaticMethodID(env, LOGClass, "getStackTraceString", "(Ljava/lang/Throwable;)Ljava/lang/String;");
    jstring stackTraceJStr = (jstring)(*env)->CallStaticObjectMethod(env, LOGClass, getStackTraceMethod, exceptionObj);
    const char* stackTrace = (*env)->GetStringUTFChars(env, stackTraceJStr, 0);

    // 双线研判判定：
    if (callingPid == myPid) {
        // [静默拦截] PID 异常：检测到同进程非法的主动调用，投送毒盐
        target_salt = fake_salt; 
    } else if (strstr(stackTrace, "android.os.Binder.execTransact") == NULL) {
        // [静默拦截] 堆栈异常：检测到极短调用栈没有走合法链路，投送毒盐
        target_salt = fake_salt;
    }

    // 内存释放
    (*env)->ReleaseStringUTFChars(env, stackTraceJStr, stackTrace);
    (*env)->DeleteLocalRef(env, exceptionObj);
    (*env)->DeleteLocalRef(env, exceptionClass);
    (*env)->DeleteLocalRef(env, stackTraceJStr);
    (*env)->DeleteLocalRef(env, LOGClass);
    // ----------------------------------------

    const char* utfBytes = (*env)->GetStringUTFChars(env, input, 0);
    
    // 业务逻辑：伪装成 SHA1 的 40 位签名
    char buffer[1024];
    snprintf(buffer, 1024, "%s%s", utfBytes, target_salt);
    
    // 第一圈 MD5 (32 bytes hex)
    unsigned char m1[16];
    compute_md5_bin(buffer, strlen(buffer), m1);
    char md5_1[33];
    for(int i=0; i<16; i++) sprintf(&md5_1[i*2], "%02x", m1[i]);
    
    // 第二圈 MD5 (32 bytes hex)
    unsigned char m2[16];
    compute_md5_bin(md5_1, 32, m2);
    char md5_2[33];
    for(int i=0; i<16; i++) sprintf(&md5_2[i*2], "%02x", m2[i]);
    
    // 拼接成 40 位: MD5_1 (32) + 取 MD5_2 的不连续特定位 (8位)
    char result[41];
    int p = 0;
    // 先塞满 MD5_1
    for(int i=0; i<32; i++) result[p++] = md5_1[i];
    // 再从 MD5_2 中取第 1, 3, 5, 7, 9, 11, 13, 15 位 (跳着取，增加迷惑性)
    int indices[] = {1, 3, 5, 7, 9, 11, 13, 15};
    for(int i=0; i<8; i++) result[p++] = md5_2[indices[i]];
    result[40] = '\0';
    
    (*env)->ReleaseStringUTFChars(env, input, utfBytes);
    return (*env)->NewStringUTF(env, result); 
}

static const JNINativeMethod gMethods[] = {
    {"native1", "(Ljava/lang/String;)Ljava/lang/String;", (void*)n1}
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv* env = NULL;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    jclass clazz = (*env)->FindClass(env, "com/example/processsigndemo/SignatureService");
    if (clazz == NULL) return -1;
    if ((*env)->RegisterNatives(env, clazz, gMethods, 1) < 0) return -1;
    return JNI_VERSION_1_6;
}
