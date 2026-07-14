--changeset Maltsev:create-auth_credentials_table
CREATE TABLE auth_credentials
(
    id       BIGSERIAL PRIMARY KEY,
    login    VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role     VARCHAR(255) NOT NULL
);
--rollback DROP TABLE auth_credentials