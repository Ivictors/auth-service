package com.empreendedorismo.authservice.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SpringDocConfig {

    @Bean
    public OpenAPI authServiceOpenAPI() {
        return new OpenAPI()
                .info(
                        new Info()
                                .title("Auth Service API")
                                .description(
                                        "Authentication and authorization microservice for the Empreendedorismo platform")
                                .version("0.1.0-SNAPSHOT"))
                .addSecurityItem(new SecurityRequirement().addList("BearerAuth"))
                .schemaRequirement(
                        "BearerAuth",
                        new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT"));
    }

    @Bean
    public OpenApiCustomizer securityCustomizer() {
        return openApi -> {
            openApi.getPaths().entrySet().stream()
                    .filter(entry -> entry.getKey().matches("/auth/(register|login|refresh)"))
                    .forEach(
                            entry ->
                                    entry.getValue()
                                            .readOperations()
                                            .forEach(operation -> operation.setSecurity(null)));
        };
    }
}
