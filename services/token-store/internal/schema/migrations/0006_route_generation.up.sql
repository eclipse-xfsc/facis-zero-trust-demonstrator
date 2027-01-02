-- One counter per route, raised by every retirement (token-store retire, POST /internal/retire). An
-- acquisition reads it before it asks for an outcome and activates only if it is unchanged, under the
-- route's advisory lock, so a token obtained before a retirement never activates after it. A route
-- without a row is at generation 0.
CREATE TABLE route_generation (
    peer_zone  text   NOT NULL,
    audience   text   NOT NULL,
    tenant     text   NOT NULL,
    generation bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (peer_zone, audience, tenant)
);
