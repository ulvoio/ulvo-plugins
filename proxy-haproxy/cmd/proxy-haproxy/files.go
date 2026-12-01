package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// writeFile writes a file the way every secret-bearing or configuration file
// is written: a new temporary name created with O_EXCL and mode 0600, then
// renamed over the target. No chmod afterwards, so the mode is never wider
// than 0600 at any moment.
func writeFile(path string, data []byte) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// err400Text is the answer to a request that HAProxy's parser refuses: the same
// 400 the plugin's rules make (plain text, "bad request"). An errorfile is the
// whole HTTP response, with CRLF line ends.
const err400Text = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nbad request\n"

// writeFiles writes the configuration below l.Root.
func writeFiles(l layout, f files) error {
	if err := os.MkdirAll(filepath.Join(l.Root, "m"), 0o700); err != nil {
		return err
	}
	for _, n := range mapNames {
		if err := writeFile(l.mapPath(n), []byte(f.Maps[n])); err != nil {
			return err
		}
	}
	if err := writeFile(l.crtList(), []byte(f.CrtList)); err != nil {
		return err
	}
	if err := writeFile(l.lua(), []byte(podosLua)); err != nil {
		return err
	}
	if err := writeFile(l.err400(), []byte(err400Text)); err != nil {
		return err
	}
	return writeFile(l.cfg(), []byte(f.cfg()))
}

// cleanDir removes everything below dir (the adapter's start: no file of an
// earlier run, no key, survives) and makes the directories the layout needs.
func cleanDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Join(dir, "crt"), 0o700)
}

// cleanPEMs removes the certificate files whose ID is not in keep.
func cleanPEMs(l layout, keep map[string]bool) {
	ents, err := os.ReadDir(filepath.Join(l.Dir, "crt"))
	if err != nil {
		return
	}
	files := map[string]bool{}
	for id, ok := range keep {
		if ok {
			files[pemName(id)] = true
		}
	}
	for _, e := range ents {
		if !files[e.Name()] {
			_ = os.Remove(filepath.Join(l.Dir, "crt", e.Name()))
		}
	}
}

// cleanPEM re-encodes a certificate chain and its key (rule S1). Nothing of the
// received text is kept: the chain is decoded block by block (only CERTIFICATE
// blocks, each parsed), the key is parsed and written again as PKCS#8. Text
// outside the blocks, another block type or a second key refuses the table: a
// blank line inside what goes to the runtime socket would end a command.
func cleanPEM(chain, key string) ([]byte, error) {
	var out bytes.Buffer
	rest := []byte(chain)
	n := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) > 0 {
			return nil, errors.New("the certificate chain holds a block that is not a certificate")
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return nil, errors.New("the certificate chain holds an unreadable certificate")
		}
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}); err != nil {
			return nil, err
		}
		n++
		if n > 8 {
			return nil, errors.New("the certificate chain is too long")
		}
	}
	if n == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the certificate chain is not a plain list of certificates")
	}
	blk, rest := pem.Decode([]byte(key))
	if blk == nil || len(bytes.TrimSpace(rest)) != 0 || len(blk.Headers) > 0 {
		return nil, errors.New("the private key is not one plain PEM block")
	}
	var k any
	var err error
	switch blk.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	default:
		return nil, errors.New("the private key block has an unknown type")
	}
	if err != nil {
		return nil, errors.New("the private key is unreadable")
	}
	switch k.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
	default:
		return nil, errors.New("the private key type is not supported")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("the private key cannot be written")
	}
	if err := pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

// writePlaceholder writes a self-signed certificate for a name no host has: it
// lets `strict-sni` start while no host has TLS. Its key never leaves this
// call and serves nothing.
func writePlaceholder(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "placeholder.invalid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), DNSNames: []string{"placeholder.invalid"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	return writeFile(path, b.Bytes())
}
