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
package de.gematik.liana.client;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import de.gematik.liana.TestPorts;
import de.gematik.liana.admin.AdminServer;
import de.gematik.liana.konnektor.Credentials;
import de.gematik.liana.konnektor.KonConfig;
import de.gematik.liana.konnektor.Konnektor;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import java.io.IOException;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * LIANA-133 AC 1 and AC 4: Konnektor client against LIANA with ID.AK.AUT brainpoolP256r1 and client
 * auth (ANCL_CAUT_MANDATORY, TIP1-A_4516). The legacy TLS 1.2 client is rejected even with
 * credentials from the exported {@code .kon} file.
 */
@QuarkusTest
@TestProfile(KonnektorClientTlsTest.BrainpoolMutualTls.class)
class KonnektorClientTlsTest {

  public static class BrainpoolMutualTls implements QuarkusTestProfile {
    @Override
    public Map<String, String> getConfigOverrides() {
      return TestPorts.config(
          "liana.infrastructure.konnektor.gsmc-k.ak-aut", "./support/pki/server/ak-aut-bp256.p12",
          "liana.tls.url", "https://localhost:" + TestPorts.TLS,
          "liana.tls.client-auth", "true",
          "liana.kon-export.url", "https://localhost:" + TestPorts.TLS + "/",
          "liana.kon-export.credentials.type", "pkcs12",
          "liana.kon-export.credentials.username", "",
          "liana.kon-export.credentials.keystore", "./support/pki/clients/cs1-bp256.p12",
          "liana.kon-export.credentials.password", "liana");
    }
  }

  @Inject AdminServer admin;

  @Test
  @DisplayName("Der TLS-1.2-Konnektor-Client wird trotz gültigem Client-Zertifikat abgelehnt")
  void rejectsLegacyClient() throws Exception {
    KonConfig kon = KonnektorClientTest.export(admin.port());
    assertInstanceOf(Credentials.Pkcs12.class, kon.credentials());
    try (Konnektor konnektor = Konnektor.builder().kon(kon).build()) {
      assertThrows(IOException.class, konnektor::serviceDirectory);
    }
  }

  @Test
  @DisplayName("Ohne Client-Zertifikat lehnt LIANA die Verbindung ab")
  void ohneClientZertifikat() throws Exception {
    assertThrows(
        IOException.class,
        () ->
            de.gematik.liana.TlsProbe.bc()
                .protocols("TLSv1.3")
                .namedGroups("brainpoolP256r1tls13")
                .get(TestPorts.TLS, "/connector.sds"));
  }
}
