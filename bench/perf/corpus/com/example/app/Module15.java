package com.example.app;
public class Module15 {
    private final String field0 = "const-Module15-0";
    private final String field1 = "const-Module15-1";
    private final String field2 = "const-Module15-2";

    public String op0(String in) {
        String k = "https://api.example.com/v150/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "api-key-151";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "s3cr3t-salt-152";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }

    public String op3(String in) {
        String k = "api-key-153";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op4(String in) {
        String k = "https://api.example.com/v154/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op5(String in) {
        String k = "AES/CBC/PKCS5Padding";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }

    public String op6(String in) {
        String k = "https://api.example.com/v156/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op7(String in) {
        String k = "api-key-157";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }
}
