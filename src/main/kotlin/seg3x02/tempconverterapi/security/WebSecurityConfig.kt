package seg3x02.tempconverterapi.security

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.Customizer
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.provisioning.InMemoryUserDetailsManager
import org.springframework.security.web.SecurityFilterChain

@Configuration
@EnableWebSecurity
class WebSecurityConfig {

    // je defini les Règles d'accès : toutes les requêtes doivent être authentifiées en Basic Auth
    @Bean
    fun securityFilterChain(http: HttpSecurity): SecurityFilterChain {
        http
            .csrf { csrf -> csrf.disable() }                       // API REST : pas de formulaire inutile
            .authorizeHttpRequests { auth ->
                auth.anyRequest().authenticated()                  // TOUTES les requêtes exigent un login
            }
            .httpBasic(Customizer.withDefaults())                  // Authentification Basic
            .sessionManagement { session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS) // pas de session : identifiants à chaque requête
            }
        return http.build()
    }

    // 2) Utilisateurs en mémoire
    @Bean
    fun userDetailsService(encoder: PasswordEncoder): UserDetailsService {
        val user1 = User.withUsername("user1")
            .password(encoder.encode("pass1"))
            .roles("USER")
            .build()
        val user2 = User.withUsername("user2")
            .password(encoder.encode("pass2"))
            .roles("USER")
            .build()
        return InMemoryUserDetailsManager(user1, user2)
    }

    // 3) Encodeur de mots de passe (BCrypt)
    @Bean
    fun passwordEncoder(): PasswordEncoder = BCryptPasswordEncoder()
}