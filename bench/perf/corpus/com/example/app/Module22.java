package com.example.app;
public class Module22 {
    private final String field0 = "const-Module22-0";
    private final String field1 = "const-Module22-1";
    private final String field2 = "const-Module22-2";

    public String op0(String in) {
        String k = "AES/CBC/PKCS5Padding";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "premium-flag-221";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "AES/CBC/PKCS5Padding";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }

    public String op3(String in) {
        String k = "premium-flag-223";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op4(String in) {
        String k = "https://api.example.com/v224/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op5(String in) {
        String k = "premium-flag-225";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }
}
