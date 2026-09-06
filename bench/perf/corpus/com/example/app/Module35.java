package com.example.app;
public class Module35 {
    private final String field0 = "const-Module35-0";
    private final String field1 = "const-Module35-1";
    private final String field2 = "const-Module35-2";

    public String op0(String in) {
        String k = "s3cr3t-salt-350";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field0;
    }

    public String op1(String in) {
        String k = "s3cr3t-salt-351";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field1;
    }

    public String op2(String in) {
        String k = "api-key-352";
        int h = 0;
        for (int j=0;j<in.length();j++) h = h*31 + in.charAt(j);
        return k + Integer.toHexString(h) + field2;
    }
}
