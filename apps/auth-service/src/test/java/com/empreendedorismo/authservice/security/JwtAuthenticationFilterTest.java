package com.empreendedorismo.authservice.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

@ExtendWith(MockitoExtension.class)
@DisplayName("JwtAuthenticationFilter Unit Tests")
class JwtAuthenticationFilterTest {

    @Mock private JwtService jwtService;

    @Mock private HttpServletRequest request;

    @Mock private HttpServletResponse response;

    @Mock private FilterChain filterChain;

    private JwtAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        filter = new JwtAuthenticationFilter(jwtService);
    }

    @Test
    @DisplayName("shouldSetRoleLojistaAuthoritiesWhenTokenContainsLojistaRole")
    void shouldSetRoleLojistaAuthorities() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer valid.token");
        when(jwtService.isTokenValid("valid.token")).thenReturn(true);
        when(jwtService.getUserIdFromToken("valid.token")).thenReturn("user-123");
        when(jwtService.getRoleFromToken("valid.token")).thenReturn("LOJISTA");

        filter.doFilterInternal(request, response, filterChain);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth).isNotNull();
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_LOJISTA");
    }

    @Test
    @DisplayName("shouldSetRoleAdminAuthoritiesWhenTokenContainsAdminRole")
    void shouldSetRoleAdminAuthorities() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer valid.token");
        when(jwtService.isTokenValid("valid.token")).thenReturn(true);
        when(jwtService.getUserIdFromToken("valid.token")).thenReturn("user-456");
        when(jwtService.getRoleFromToken("valid.token")).thenReturn("ADMIN");

        filter.doFilterInternal(request, response, filterChain);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth).isNotNull();
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    @DisplayName("shouldSetRoleClienteAuthoritiesWhenTokenContainsClienteRole")
    void shouldSetRoleClienteAuthorities() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer valid.token");
        when(jwtService.isTokenValid("valid.token")).thenReturn(true);
        when(jwtService.getUserIdFromToken("valid.token")).thenReturn("user-789");
        when(jwtService.getRoleFromToken("valid.token")).thenReturn("CLIENTE");

        filter.doFilterInternal(request, response, filterChain);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth).isNotNull();
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_CLIENTE");
    }

    @Test
    @DisplayName("shouldNotPopulateSecurityContextWhenTokenIsInvalid")
    void shouldNotPopulateSecurityContextForInvalidToken() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Bearer invalid.token");
        when(jwtService.isTokenValid("invalid.token")).thenReturn(false);

        filter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(jwtService, never()).getUserIdFromToken("invalid.token");
        verify(jwtService, never()).getRoleFromToken("invalid.token");
    }

    @Test
    @DisplayName("shouldNotPopulateSecurityContextWhenNoAuthorizationHeader")
    void shouldNotPopulateSecurityContextForMissingHeader() throws Exception {
        when(request.getHeader("Authorization")).thenReturn(null);

        filter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }
}
