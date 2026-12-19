package main

type ptySession interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Resize(cols, rows int) error
	Kill()
	Wait() (int, error)
	Close() error
}
