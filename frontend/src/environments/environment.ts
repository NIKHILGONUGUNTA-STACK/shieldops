interface AegisRuntimeConfig {
  apiBaseUrl?: string;
  keycloakUrl?: string;
  keycloakRealm?: string;
  keycloakClientId?: string;
}

const runtimeConfig: AegisRuntimeConfig =
  (typeof window !== 'undefined' && (window as unknown as { __AEGIS_CONFIG__?: AegisRuntimeConfig }).__AEGIS_CONFIG__) || {};

export const environment = {
  production: true,
  apiBaseUrl: runtimeConfig.apiBaseUrl ?? '',
  keycloak: {
    url: runtimeConfig.keycloakUrl ?? '/auth',
    realm: runtimeConfig.keycloakRealm ?? 'aegis',
    clientId: runtimeConfig.keycloakClientId ?? 'aegis-frontend'
  }
};
