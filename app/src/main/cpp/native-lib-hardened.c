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
static void dx(char* s, int l) { for(int i=0; i<l; i++) s[i] ^= 0x5; }


typedef struct {
    char stack[16][1024];
    int top;
} VMContext;

static void vm_push(VMContext* ctx, const char* s) {
    if (ctx->top < 16) strcpy(ctx->stack[ctx->top++], s);
}

static void vm_pop(VMContext* ctx, char* out) {
    if (ctx->top > 0) strcpy(out, ctx->stack[--ctx->top]);
}

// 模拟 OLLVM FLA (控制流平坦化) 的解释器
static jstring vm_execute(JNIEnv* env, const unsigned char* bytecode, int len, const char* input) {
    VMContext ctx;
    ctx.top = 0;
    int pc = 0;
    unsigned int state = 0x12345678; // 控制流状态机
    char buf1[1024], buf2[1024], tmp[1024];

    // 这个循环在 IDA Pro F5 下会极其凌乱
    while (pc < len || state != 0) {
        switch (state) {
            case 0x12345678: { // Fetch Next Opcode
                if (pc >= len) { state = 0; break; }
                unsigned char op = bytecode[pc++];
                state = (op << 16) | 0xAAAA;
                break;
            }
            case (0x1A << 16) | 0xAAAA: // OP_PUSH_INPUT
                vm_push(&ctx, input);
                state = 0x12345678;
                break;
            case (0x2B << 16) | 0xAAAA: // OP_PUSH_SALT
                { char s[] = {0x36, 0x64, 0x3c, 0x63, 0x37, 0x60, 0x3d, 0x66, 0x34, 0x61, 0x32, 0x6b, 0x30, 0x61, 0x31, 0x63, 0x33, 0x65, 0x35, 0x65, 0x33, 0x64, 0x37, 0x66, 0x34, 0x64, 0x3c, 0x61, 0x36, 0x63, 0x32, 0x62, 0x00};
                for(int i=0; i<32; i++) s[i]^=0x5; vm_push(&ctx, s); }
                state = 0x12345678;
                break;
            case (0x3C << 16) | 0xAAAA: // OP_CONCAT
                vm_pop(&ctx, buf2); vm_pop(&ctx, buf1);
                sprintf(tmp, "%s%s", buf1, buf2);
                vm_push(&ctx, tmp);
                state = 0x12345678;
                break;
            case (0x4D << 16) | 0xAAAA: // OP_MD5
                vm_pop(&ctx, buf1);
                unsigned char m[16]; compute_md5_bin(buf1, strlen(buf1), m);
                for(int i=0; i<16; i++) sprintf(&tmp[i*2], "%02x", m[i]);
                vm_push(&ctx, tmp);
                state = 0x12345678;
                break;
            case (0x5E << 16) | 0xAAAA: // OP_SUBSTR8
                vm_pop(&ctx, buf1);
                unsigned char m2[16]; compute_md5_bin(buf1, 32, m2);
                for(int i=0; i<4; i++) sprintf(&tmp[i*2], "%02x", m2[i]);
                tmp[8] = '\0';
                vm_push(&ctx, tmp);
                state = 0x12345678;
                break;
            case (0xFF << 16) | 0xAAAA: // OP_RET
                vm_pop(&ctx, buf1);
                return (*env)->NewStringUTF(env, buf1);
            default:
                state = 0;
                break;
        }
    }
    return (*env)->NewStringUTF(env, "");
}


#define TAG "SecEngine"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)

static int global_expected_guard = 0;

// 仅保留最核心的 Ptrace 占坑逻辑，不再进行 Frida 特征扫描
void* monitor_thread(void* arg) {
    while (1) {
        // 检查 TracerPid 是否还是我们的守护进程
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
        
        // 如果 TracerPid 变成了 0（被脱掉）或变成了其他 PID（被 IDA 附加）
        if (tracer_pid != global_expected_guard) {
            exit(0); // 发现异常，静默退出
        }
        usleep(500000); // 降低频率，保持稳定
    }
    return NULL;
}

void __attribute__((constructor)) init_anti_debug() {
    pid_t child = fork();
    if (child == 0) {
        // 守护进程 (Guard)
        pid_t ppid = getppid();
        if (ptrace(PTRACE_ATTACH, ppid, NULL, NULL) < 0) {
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
        // 业务进程 (Service)
        global_expected_guard = (int)child;
        prctl(PR_SET_NAME, "kworker/u1:2", 0, 0, 0);
        
        pthread_t t;
        pthread_create(&t, NULL, monitor_thread, NULL);
        pthread_detach(t);
    }
}

jstring n1(JNIEnv* env, jobject obj, jstring input) {
    if (input == NULL) return (*env)->NewStringUTF(env, "");
    const char* utfBytes = (*env)->GetStringUTFChars(env, input, 0);
    
    // 不透明谓词混淆
    unsigned int x = 10, y = 20;
    if ((x + y) * (x - y) != (x*x - y*y)) {
       // 永远执行不到的死代码
       LOGD("Dead code triggered");
       return (*env)->NewStringUTF(env, "fail");
    }

    // 只有受保护时才执行
    if (global_expected_guard != 0) {
        const unsigned char bytecode[] = {0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x3C, 0xFF};
        jstring res = vm_execute(env, bytecode, sizeof(bytecode), utfBytes);
        (*env)->ReleaseStringUTFChars(env, input, utfBytes);
        return res;
    }
    
    return (*env)->NewStringUTF(env, "Error: Guard State Unknown");
}

static const JNINativeMethod gMethods[] = {
    {"native1", "(Ljava/lang/String;)Ljava/lang/String;", (void*)n1}
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv* env = NULL;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    jclass clazz = (*env)->FindClass(env, ({ char v_com_example_processsigndemo_SignatureService[] = {0x66, 0x6a, 0x68, 0x2a, 0x60, 0x7d, 0x64, 0x68, 0x75, 0x69, 0x60, 0x2a, 0x75, 0x77, 0x6a, 0x66, 0x60, 0x76, 0x76, 0x76, 0x6c, 0x62, 0x6b, 0x61, 0x60, 0x68, 0x6a, 0x2a, 0x56, 0x6c, 0x62, 0x6b, 0x64, 0x71, 0x70, 0x77, 0x60, 0x56, 0x60, 0x77, 0x73, 0x6c, 0x66, 0x60, 0x00}; dx(v_com_example_processsigndemo_SignatureService, 44); v_com_example_processsigndemo_SignatureService; }));
    if (clazz == NULL) return -1;
    if ((*env)->RegisterNatives(env, clazz, gMethods, 1) < 0) return -1;
    return JNI_VERSION_1_6;
}
