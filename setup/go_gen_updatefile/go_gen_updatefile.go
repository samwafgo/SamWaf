package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"SamWaf/binarydist"
)

var version, genDir string

type current struct {
	Version    string
	Sha256     []byte
	Desc       string
	UpdateTime string
}

func generateSha256(path string) []byte {
	h := sha256.New()
	b, err := ioutil.ReadFile(path)
	if err != nil {
		fmt.Println(err)
	}
	h.Write(b)
	sum := h.Sum(nil)
	return sum
	//return base64.URLEncoding.EncodeToString(sum)
}

type gzReader struct {
	z, r io.ReadCloser
}

func (g *gzReader) Read(p []byte) (int, error) {
	return g.z.Read(p)
}

func (g *gzReader) Close() error {
	g.z.Close()
	return g.r.Close()
}

func newGzReader(r io.ReadCloser) io.ReadCloser {
	var err error
	g := new(gzReader)
	g.r = r
	g.z, err = gzip.NewReader(r)
	if err != nil {
		panic(err)
	}
	return g
}

func createUpdate(path string, platform string, desc string) {
	c := current{Version: version, Sha256: generateSha256(path), Desc: desc, UpdateTime: fmt.Sprintf("%s", time.Now().Format("2006-01-02 15:04:05"))}

	b, err := json.MarshalIndent(c, "", "    ")
	if err != nil {
		fmt.Println("error:", err)
	}
	err = ioutil.WriteFile(filepath.Join(genDir, platform+".json"), b, 0755)
	if err != nil {
		panic(err)
	}

	os.MkdirAll(filepath.Join(genDir, version), 0755)

	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	f, err := ioutil.ReadFile(path)
	if err != nil {
		panic(err)
	}
	w.Write(f)
	w.Close() // You must close this first to flush the bytes to the buffer.
	err = ioutil.WriteFile(filepath.Join(genDir, version, platform+".gz"), buf.Bytes(), 0755)

	files, err := ioutil.ReadDir(genDir)
	if err != nil {
		fmt.Println(err)
	}

	for _, file := range files {
		if file.IsDir() == false {
			continue
		}
		if file.Name() == version {
			continue
		}

		os.Mkdir(filepath.Join(genDir, file.Name(), version), 0755)

		fName := filepath.Join(genDir, file.Name(), platform+".gz")
		old, err := os.Open(fName)
		if err != nil {
			// Don't have an old release for this os/arch, continue on
			continue
		}

		fName = filepath.Join(genDir, version, platform+".gz")
		newF, err := os.Open(fName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Can't open %s: error: %s\n", fName, err)
			os.Exit(1)
		}

		isClose := false
		if isClose {
			ar := newGzReader(old)
			defer ar.Close()
			br := newGzReader(newF)
			defer br.Close()
			patch := new(bytes.Buffer)
			//fmt.Println(len(patch.Bytes()))
			if err := binarydist.Diff(ar, br, patch); err != nil {
				panic(err)
			}
			//fmt.Println(len(patch.Bytes()))
			//fmt.Println(filepath.Join(genDir, file.Name(), version, platform))
			err2 := ioutil.WriteFile(filepath.Join(genDir, file.Name(), version, platform), patch.Bytes(), 0755)
			if err2 != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err2)
			}
		}

	}
}

func printUsage() {
	fmt.Println("")
	fmt.Println("Positional arguments:")
	fmt.Println("\tSingle platform: go_gen_updatefile myapp 1.2")
	fmt.Println("\tCross platform: go_gen_updatefile /tmp/mybinares/ 1.2")
}

func createBuildDir() {
	os.MkdirAll(genDir, 0755)
}

func resolveDescription(descText string, descFile string) (string, error) {
	if strings.TrimSpace(descFile) == "" {
		return descText, nil
	}
	b, err := os.ReadFile(descFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func main() {
	outputDirFlag := flag.String("o", "public", "Output directory for writing updates")

	descFlag := flag.String("desc", "same update", "Input program update description")
	descFileFlag := flag.String("desc-file", "", "Optional path to a UTF-8 file containing the update description (overrides -desc)")

	var defaultPlatform string
	goos := os.Getenv("GOOS")
	goarch := os.Getenv("GOARCH")
	if goos != "" && goarch != "" {
		defaultPlatform = goos + "-" + goarch
	} else {
		defaultPlatform = runtime.GOOS + "-" + runtime.GOARCH
	}
	platformFlag := flag.String("platform", defaultPlatform,
		"Target platform in the form OS-ARCH. Defaults to running os/arch or the combination of the environment variables GOOS and GOARCH if both are set.")

	flag.Parse()
	if flag.NArg() < 2 {
		fmt.Println(*descFlag)
		fmt.Println(*outputDirFlag)
		flag.Usage()
		printUsage()
		os.Exit(0)
	}
	fmt.Println(os.Args)

	platform := *platformFlag
	appPath := flag.Arg(0)
	version = flag.Arg(1)
	desc, err := resolveDescription(*descFlag, *descFileFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read -desc-file %s: %v\n", *descFileFlag, err)
		os.Exit(1)
	}
	genDir = *outputDirFlag

	fmt.Println(platform)
	fmt.Println(appPath)
	fmt.Println(version)
	fmt.Println(desc)
	fmt.Println(genDir)
	createBuildDir()

	// If dir is given create update for each file
	fi, err := os.Stat(appPath)
	if err != nil {
		panic(err)
	}

	if fi.IsDir() {
		files, err := ioutil.ReadDir(appPath)
		if err == nil {
			for _, file := range files {
				createUpdate(filepath.Join(appPath, file.Name()), file.Name(), desc)
			}
			os.Exit(0)
		}
	}

	createUpdate(appPath, platform, desc)
}
