package com.example.app;
public class Module29 {
    private final String field0 = "const-Module29-0";
    private final String field1 = "const-Module29-1";
    private final String field2 = "const-Module29-2";

    public String op0(String in) {
        String k = "api-key-290";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "https://api.example.com/v291/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "https://api.example.com/v292/token";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }
}
