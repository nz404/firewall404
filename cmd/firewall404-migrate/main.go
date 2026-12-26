// Command firewall404-migrate imports offline snapshots and can retire verified units.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"firewall404/internal/migration"
)

func main() {
	source := flag.String("source", "", "root salinan offline yang berisi var/lib dan etc")
	out := flag.String("out", "", "direktori keluaran baru di luar sumber")
	check := flag.Bool("check", false, "uji seluruh impor tanpa menerbitkan hasil")
	plan := flag.Bool("plan", false, "tampilkan kandidat peralihan tanpa melakukan perubahan")
	retireCheck := flag.Bool("retire-check", false, "periksa unit lama di host tanpa perubahan")
	retire := flag.Bool("retire", false, "hentikan dan arsipkan unit lama yang dikenali")
	flag.Parse()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if *retireCheck || *retire {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			flag.Usage()
			os.Exit(2)
		}
		paths, err := migration.Retire(*retire)
		if err != nil {
			fatal(err)
		}
		if err = enc.Encode(paths); err != nil {
			fatal(err)
		}
		return
	}
	if *plan && flag.NFlag() == 1 && flag.NArg() == 0 {
		if err := enc.Encode(migration.Plan()); err != nil {
			fatal(err)
		}
		return
	}
	if flag.NArg() != 0 || *plan || *source == "" || *check == (*out != "") {
		flag.Usage()
		os.Exit(2)
	}
	report, err := migration.Run(*source, *out)
	if err != nil {
		fatal(err)
	}
	if err = enc.Encode(report); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "firewall404-migrate:", err)
	os.Exit(1)
}
