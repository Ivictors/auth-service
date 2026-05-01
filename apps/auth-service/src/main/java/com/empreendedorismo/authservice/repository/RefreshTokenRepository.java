package com.empreendedorismo.authservice.repository;

import com.empreendedorismo.authservice.model.RefreshToken;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    RefreshToken findByTokenHash(String tokenHash);
}
