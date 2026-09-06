package com.example.app;
public class Module23 {
    private final String field0 = "const-Module23-0";
    private final String field1 = "const-Module23-1";
    private final String field2 = "const-Module23-2";

    public String op0(String in) {
        String k = "device-binding-230";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "device-binding-231";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "api-key-232";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }
}
