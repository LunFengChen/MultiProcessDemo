package com.example.processsigndemo;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.os.RemoteException;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import androidx.appcompat.app.AppCompatActivity;

public class MainActivity extends AppCompatActivity {

    private static final String TAG = "MainActivity";
    private TextView tvResult;
    private EditText etUsername;
    private EditText etPassword;
    private ISignatureCalculator mSigner;
    private boolean isBound = false;

    private ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName className, IBinder service) {
            mSigner = ISignatureCalculator.Stub.asInterface(service);
            isBound = true;
            tvResult.setText("系统已就绪");

            try {
                service.linkToDeath(new IBinder.DeathRecipient() {
                    @Override
                    public void binderDied() {
                        android.os.Process.killProcess(android.os.Process.myPid());
                        System.exit(0);
                    }
                }, 0);
            } catch (RemoteException e) {
                e.printStackTrace();
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName arg0) {
            isBound = false;
            android.os.Process.killProcess(android.os.Process.myPid());
            System.exit(0);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvResult = findViewById(R.id.tv_result);
        etUsername = findViewById(R.id.et_username);
        etPassword = findViewById(R.id.et_password);
        Button btnCalc = findViewById(R.id.btn_calc);

        Intent intent = new Intent(this, SignatureService.class);
        bindService(intent, connection, Context.BIND_AUTO_CREATE);

        btnCalc.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (!isBound || mSigner == null) {
                    tvResult.setText("请稍候...");
                    return;
                }

                String user = etUsername.getText().toString().trim();
                String pwd = etPassword.getText().toString().trim();

                if (user.isEmpty() || pwd.isEmpty()) {
                    tvResult.setText("请输入用户名和密码！");
                    return;
                }

                try {
                    // 1. 在主进程组装将要发包的参数字典
                    String timeMap = String.valueOf(System.currentTimeMillis());
                    String originalData = "username=" + user + "&password=" + pwd + "&time=" + timeMap;

                    // 处理数据并获取校验值
                    String secretSign = mSigner.calculateSignature(originalData);

                    // 3. 拿到加密武器后，主进程开始构建真正的网络请求
                    // 使用 httpbin.org 这个著名的黑客测试接口，它会把我们发给它的真实底层包原封不动地返回来
                    String realApiUrl = "https://httpbin.org/post";
                    String postBodyBytes = originalData + "&sign=" + secretSign;


                    // Android 强制规定必须在子线程发包，避免卡死主 PID
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                java.net.URL url = new java.net.URL(realApiUrl);
                                java.net.HttpURLConnection conn = (java.net.HttpURLConnection) url.openConnection();
                                conn.setRequestMethod("POST");
                                conn.setConnectTimeout(5000);
                                conn.setDoOutput(true);
                                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");

                                // 把算好的带 Sign 签名的数据，实实在在地从手机网卡写过去
                                java.io.OutputStream os = conn.getOutputStream();
                                os.write(postBodyBytes.getBytes("UTF-8"));
                                os.flush();
                                os.close();

                                int code = conn.getResponseCode();
                                java.io.InputStream is = (code == 200) ? conn.getInputStream() : conn.getErrorStream();
                                java.io.BufferedReader reader = new java.io.BufferedReader(
                                        new java.io.InputStreamReader(is));
                                StringBuilder response = new StringBuilder();
                                String line;
                                while ((line = reader.readLine()) != null) {
                                    response.append(line).append("\n");
                                }
                                reader.close();

                                // 转交主线程去更新 UI 屏幕
                                final String finalLog = response.toString(); // 👤🛡️ 只显示原始结果

                                runOnUiThread(new Runnable() {
                                    @Override
                                    public void run() {
                                        tvResult.setText(finalLog);
                                    }
                                });

                            } catch (Exception ex) {
                                ex.printStackTrace();
                                runOnUiThread(() -> tvResult.setText("错误"));
                            }
                        }
                    }).start();

                } catch (RemoteException e) {
                    e.printStackTrace();
                    tvResult.setText("系统错误");
                    System.exit(0);
                }
            }
        });
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (isBound) {
            unbindService(connection);
            isBound = false;
        }
    }
}
