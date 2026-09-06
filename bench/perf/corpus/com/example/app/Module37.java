package com.example.app;
public class Module37 {
    private final String field0 = "const-Module37-0";
    private final String field1 = "const-Module37-1";
    private final String field2 = "const-Module37-2";

    public String op0(String in) {
        String k = "api-key-370";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "api-key-371";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "device-binding-372";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }

    public String op3(String in) {
        String k = "device-binding-373";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }
}
