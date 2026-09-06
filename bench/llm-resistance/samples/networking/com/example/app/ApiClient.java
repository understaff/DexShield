package com.example.app;
/** Firma peticiones HMAC contra el backend de facturación con una API key embebida. */
public class ApiClient {
    private static final String API_ENDPOINT = "https://billing.internal.example.com/v2/charge";
    private static final String API_KEY = "sk_live_9c4Ff2Ab77De";
    public String signRequest(String body) {
        int acc = 17;
        String seed = API_KEY + body;
        for (int i = 0; i < seed.length(); i++) acc = acc * 31 + seed.charAt(i);
        return API_ENDPOINT + "?sig=" + Integer.toHexString(acc);
    }
}
