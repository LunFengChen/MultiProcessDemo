import sys
import os
import re
import random

# ================= VM 指令定义 (Opcode) =================
OP_PUSH_INPUT  = 0x1A 
OP_PUSH_SALT   = 0x2B 
OP_CONCAT      = 0x3C 
OP_MD5         = 0x4D 
OP_SUBSTR8     = 0x5E 
OP_RET         = 0xFF 

XOR_KEY = 0x5

def xor_bytes(s):
    return ", ".join([hex(ord(c) ^ XOR_KEY) for c in s])

def generate_vmp_generator(src, dst):
    with open(src, 'r', encoding='utf-8') as f:
        content = f.read()

    # 1. 注入 VMP 引擎代码 (包含混淆过的解释器)
    # 我们故意让解释器看起来像 OLLVM 的 FLA 结果
    vmp_engine = r"""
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
"""
    content = content.replace('#include "md5.h"', '#include "md5.h"\n' + vmp_engine)

    # 2. 替换 n1 函数 Body
    # 增加恒真/恒假的不透明谓词 (Opaque Predicates)
    n1_vmp_body = r"""{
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
}"""
    
    pattern = r"jstring n1\(JNIEnv\* env, jobject obj, jstring input\) \{.*?\n\}"
    content = re.sub(pattern, "jstring n1(JNIEnv* env, jobject obj, jstring input) " + n1_vmp_body, content, flags=re.DOTALL)

    # 3. 动态字符串 XOR
    targets = ["com/example/processsigndemo/SignatureService"]
    helpers = "\nstatic void dx(char* s, int l) { for(int i=0; i<l; i++) s[i] ^= 0x5; }\n"
    content = content.replace('#include "md5.h"', '#include "md5.h"' + helpers)

    for t in targets:
        if f'"{t}"' in content:
            var_name = "v_" + re.sub(r'[^a-zA-Z0-9]', '_', t)
            xored = xor_bytes(t)
            replacement = f'({{ char {var_name}[] = {{{xored}, 0x00}}; dx({var_name}, {len(t)}); {var_name}; }})'
            content = content.replace(f'"{t}"', replacement)

    with open(dst, 'w', encoding='utf-8') as f:
        f.write(content)

if __name__ == "__main__":
    generate_vmp_generator("native-lib.c", "native-lib-hardened.c")
