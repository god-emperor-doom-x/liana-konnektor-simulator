/*
 * Copyright 2026 gematik GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 */
package de.gematik.liana.crypto;

import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.DelegatingSslContext;
import io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.netty.handler.ssl.JdkSslContext;
import io.netty.handler.ssl.SslContext;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.net.JdkSSLEngineOptions;
import io.vertx.core.net.KeyCertOptions;
import io.vertx.core.spi.tls.SslContextFactory;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;
import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;

/**
 * TLS server options for the Konnektor interface and KMS (TIP1-A_4806-01). The context always comes
 * from {@link CryptoProviders#tls()}, never from the globally registered BCJSSE (no Brainpool) or
 * from SunJSSE; LIANA sets groups and signature schemes per connection via the BCJSSE API.
 *
 * <ul>
 *   <li>The Konnektor listener prefers TLS 1.3 with AES-GCM and accepts TLS 1.2 for existing client
 *       systems. The KMS and management listeners keep the TLS 1.2 policy.
 *   <li>GS-A_4384-03, GS-A_5345-04: ECDHE-RSA with AES-GCM and AES-CBC, for ECC identities
 *       ECDHE-ECDSA with AES-GCM
 *   <li>ECDHE over P-256 and P-384, plus the Brainpool P-256 and P-384 group identifiers for each
 *       TLS version
 *   <li>A_21275-01: signatures in the handshake only with SHA-256, SHA-384, SHA-512
 *   <li>TIP1-A_4516: optional client authentication against ANCL_CCERT_LIST ({@link
 *       ClientCertificateList}, at runtime {@link ClientCertificates}), decided anew for each
 *       handshake
 * </ul>
 */
public final class KonnektorTls {

  static final String PROTOCOL = "TLSv1.2";

  static final List<String> CIPHER_SUITES =
      List.of(
          "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
          "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
          "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
          "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
          "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
          "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384");

  static final String[] NAMED_GROUPS = {
    "secp256r1", "secp384r1", "brainpoolP256r1", "brainpoolP384r1"
  };

  static final String[] SIGNATURE_SCHEMES = {
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "ecdsa_brainpoolP256r1tls13_sha256",
    "ecdsa_brainpoolP384r1tls13_sha384",
    "ecdsa_brainpoolP512r1tls13_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
    "rsa_pkcs1_sha256",
    "rsa_pkcs1_sha384",
    "rsa_pkcs1_sha512"
  };

  private record ServerPolicy(
      List<String> protocols, List<String> cipherSuites, List<String> namedGroups) {}

  private static final ServerPolicy LEGACY =
      new ServerPolicy(List.of(PROTOCOL), CIPHER_SUITES, List.of(NAMED_GROUPS));

  private static final ServerPolicy KONNEKTOR =
      new ServerPolicy(
          List.of("TLSv1.3", PROTOCOL),
          Stream.concat(
                  Stream.of("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"),
                  CIPHER_SUITES.stream())
              .toList(),
          Stream.concat(
                  Stream.of(NAMED_GROUPS),
                  Stream.of("brainpoolP256r1tls13", "brainpoolP384r1tls13"))
              .toList());

  private KonnektorTls() {}

  /** Preferred TLS version of the Konnektor interface, for the admin API (LIANA-149). */
  public static String protocol() {
    return KONNEKTOR.protocols().getFirst();
  }

  /** Offered cipher suites in order of preference, for the admin API (LIANA-149). */
  public static List<String> cipherSuites() {
    return KONNEKTOR.cipherSuites();
  }

  /** Offered curves (named groups), for the admin API (LIANA-149). */
  public static List<String> namedGroups() {
    return KONNEKTOR.namedGroups();
  }

  /**
   * TLS 1.2 options for an HTTPS server with {@code identity}; with {@code clients} it requires a
   * client certificate from this list (ANCL_CAUT_MANDATORY Enabled, ANCL_CAUT_MODE CERTIFICATE),
   * without it performs no client authentication.
   */
  public static HttpServerOptions serverOptions(TlsIdentity identity, ClientCertificateList clients)
      throws GeneralSecurityException {
    return serverOptions(
        (X509KeyManager) identity.keyManagerFactory().getKeyManagers()[0],
        clients == null ? null : new ClientAuthentication(() -> true, clients),
        LEGACY);
  }

  /**
   * Client authentication that applies per handshake (LIANA-65): {@code required} says whether a
   * certificate is required (ANCL_CAUT_MANDATORY with ANCL_CAUT_MODE CERTIFICATE), {@code trust}
   * checks it (ANCL_CCERT_LIST).
   */
  public record ClientAuthentication(BooleanSupplier required, X509TrustManager trust) {}

  /**
   * Options for the Konnektor listener, which queries identity ({@code keyManager}) and client
   * authentication ({@code clients}, {@code null}: never) anew on each handshake: changes via the
   * KMS take effect without restarting the server.
   */
  public static HttpServerOptions serverOptions(
      X509KeyManager keyManager, ClientAuthentication clients) {
    return serverOptions(keyManager, clients, KONNEKTOR);
  }

  private static HttpServerOptions serverOptions(
      X509KeyManager keyManager, ClientAuthentication clients, ServerPolicy policy) {
    HttpServerOptions options =
        new HttpServerOptions()
            .setSsl(true)
            .setEnabledSecureTransportProtocols(Set.copyOf(policy.protocols()))
            .setKeyCertOptions(KeyCertOptions.wrap(keyManager))
            .setSslEngineOptions(new EngineOptions(clients, policy));
    policy.cipherSuites().forEach(options::addEnabledCipherSuite);
    return options;
  }

  /** Vert.x engine whose SSLContext comes from {@link CryptoProviders#tls()}. */
  private static final class EngineOptions extends JdkSSLEngineOptions {

    private final ClientAuthentication clients;
    private final ServerPolicy policy;

    EngineOptions(ClientAuthentication clients, ServerPolicy policy) {
      this.clients = clients;
      this.policy = policy;
    }

    @Override
    public JdkSSLEngineOptions copy() {
      return new EngineOptions(clients, policy);
    }

    @Override
    public SslContextFactory sslContextFactory() {
      return new Factory(clients, policy);
    }
  }

  private static final class Factory implements SslContextFactory {

    private final ClientAuthentication clients;
    private final ServerPolicy policy;
    private KeyManagerFactory keyManagers;

    Factory(ClientAuthentication clients, ServerPolicy policy) {
      this.clients = clients;
      this.policy = policy;
    }

    @Override
    public SslContextFactory keyMananagerFactory(KeyManagerFactory factory) {
      this.keyManagers = factory;
      return this;
    }

    @Override
    public SslContext create() throws SSLException {
      try {
        SSLContext context =
            SSLContext.getInstance(policy.protocols().getFirst(), CryptoProviders.tls());
        context.init(
            keyManagers.getKeyManagers(),
            clients == null ? null : new TrustManager[] {clients.trust()},
            new SecureRandom());
        SslContext netty =
            new JdkSslContext(
                context,
                false,
                policy.cipherSuites(),
                IdentityCipherSuiteFilter.INSTANCE,
                ApplicationProtocolConfig.DISABLED,
                ClientAuth.NONE,
                policy.protocols().toArray(String[]::new),
                false);
        return new DelegatingSslContext(netty) {
          @Override
          protected void initEngine(SSLEngine engine) {
            BCSSLEngine bc = (BCSSLEngine) engine;
            BCSSLParameters parameters = bc.getParameters();
            parameters.setNamedGroups(policy.namedGroups().toArray(String[]::new));
            parameters.setSignatureSchemes(SIGNATURE_SCHEMES);
            parameters.setNeedClientAuth(clients != null && clients.required().getAsBoolean());
            bc.setParameters(parameters);
          }
        };
      } catch (GeneralSecurityException e) {
        throw new SSLException("TLS-Kontext nicht anlegbar", e);
      }
    }
  }
}
