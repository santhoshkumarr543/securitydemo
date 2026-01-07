package com.example.securitydemo;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

import javax.sql.DataSource;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration

//@EnableWebSecurity - It's Used for enable the websecurity
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    // It's refers the application properties and get the DB details
    @Autowired
    DataSource dataSource;

    @Bean
    SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception{
        http.authorizeHttpRequests((requests) ->
                requests.requestMatchers("/h2-console/**").permitAll()
                .anyRequest().authenticated());
        http.sessionManagement((session
                -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)));
        http.httpBasic(withDefaults());
        http.headers(headers ->
                headers.frameOptions(frameOptons -> frameOptons.sameOrigin()));
        http.csrf(csrf -> csrf.disable());
        return http.build();
    }

    @Bean
    // UserDetailsService - It's helps to create the users
    public UserDetailsService userDetailsService(){
        UserDetails user1 = User.withUsername("user1")
                .password(passwordEncoder().encode("password1"))
                .roles("USER")
                .build();

        UserDetails admin = User.withUsername("admin")
                .password(passwordEncoder().encode("password2"))
                .roles("ADMIN")
                .build();

        // JdbcUserDetailsManager - used to create the userdetails in DB
        // For store the these user details in DB we need schema, which is mentioned in schema.sql file.it's created under resources folder
        JdbcUserDetailsManager userDetailsManager = new JdbcUserDetailsManager(dataSource);
        userDetailsManager.createUser(user1);
        userDetailsManager.createUser(admin);
        return userDetailsManager;

        // InMemoryUserDetailsManager - This is for InMemory Management
        //return new InMemoryUserDetailsManager(user1, admin);
    }

    @Bean
    // Interface: PasswordEncoder - Used to Encrypt the password using bcypt algorithm
    public PasswordEncoder passwordEncoder(){
        return new BCryptPasswordEncoder();
    }
}
