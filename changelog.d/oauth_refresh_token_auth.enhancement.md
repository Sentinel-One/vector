Added an `oauth_refresh_token` auth strategy for the `scol` source. It supports identity providers that rotate the refresh token on every use: the rotated token is kept in the source's checkpoint store and saved before the new access token is used.

authors: JuanMantica45
