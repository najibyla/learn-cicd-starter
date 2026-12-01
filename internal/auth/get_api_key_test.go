package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	cases := []struct {
		name string
		// On passe la valeur brute de l'en-tete plutot qu'un http.Header
		// deja construit : la chaine vide signifie "aucun en-tete", ce
		// qu'on ne pourrait pas distinguer autrement.
		header      string
		omitHeader  bool
		wantKey     string
		wantErr     bool
		wantErrIs   error // erreur exacte attendue, quand elle est exportee
		description string
	}{
		{
			name:        "cle valide",
			header:      "ApiKey abc123",
			wantKey:     "abc123",
			description: "le cas nominal : le second mot est la cle",
		},
		{
			name:        "aucun en-tete",
			omitHeader:  true,
			wantErr:     true,
			wantErrIs:   ErrNoAuthHeaderIncluded,
			description: "erreur sentinelle, comparable avec errors.Is",
		},
		{
			name:        "en-tete vide",
			header:      "",
			wantErr:     true,
			wantErrIs:   ErrNoAuthHeaderIncluded,
			description: "Header.Get rend \"\" dans les deux cas, meme erreur",
		},
		{
			name:        "schema inconnu",
			header:      "Bearer abc123",
			wantErr:     true,
			description: "seul le schema ApiKey est accepte",
		},
		{
			name:        "schema seul, sans cle",
			header:      "ApiKey",
			wantErr:     true,
			description: "il manque le second mot",
		},
		{
			name:        "casse differente",
			header:      "apikey abc123",
			wantErr:     true,
			description: "la comparaison du schema est sensible a la casse",
		},
		{
			name:        "mots supplementaires",
			header:      "ApiKey abc123 de trop",
			wantKey:     "abc123",
			description: "seul le deuxieme mot compte, le reste est ignore",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if !tc.omitHeader {
				headers.Set("Authorization", tc.header)
			}

			key, err := GetAPIKey(headers)

			if tc.wantErr {
				if err == nil {
					t.Fatalf("attendu une erreur (%s), obtenu cle=%q",
						tc.description, key)
				}
				if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
					t.Errorf("attendu l'erreur %v, obtenu %v",
						tc.wantErrIs, err)
				}
				return
			}

			if err != nil {
				t.Fatalf("erreur inattendue : %v (%s)", err, tc.description)
			}
			if key != tc.wantKey {
				t.Errorf("attendu la cle %q, obtenu %q (%s)",
					tc.wantKey, key, tc.description)
			}
		})
	}
}
