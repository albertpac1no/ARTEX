package cryptogate

import "os"

func osStat(name string) (os.FileInfo, error) { return os.Stat(name) }
func readFile(name string) ([]byte, error)    { return os.ReadFile(name) }
