package com.example.processsigndemo;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

public class SignatureService extends Service {
    private static final String TAG = "SignatureService";

    // 加载 Native 库
    static {
        System.loadLibrary("sign");
    }

    // 声明 Native 方法
    public native String native1(String input);

    private final ISignatureCalculator.Stub mBinder = new ISignatureCalculator.Stub() {
        @Override
        public String calculateSignature(String params) {
            Log.d(TAG, "C");
            return native1(params);
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        Log.d(TAG, "I");
    }

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    @Override
    public boolean onUnbind(Intent intent) {
        return super.onUnbind(intent);
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        Log.d(TAG, "U");
    }
}
