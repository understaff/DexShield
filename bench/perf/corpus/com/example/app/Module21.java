package com.example.app;
public class Module21 {
    private final String field0 = "const-Module21-0";
    private final String field1 = "const-Module21-1";
    private final String field2 = "const-Module21-2";

    public String op0(String in) {
        String k = "device-binding-210";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "AES/CBC/PKCS5Padding";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "premium-flag-212";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }

    public String op3(String in) {
        String k = "api-key-213";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }
}
