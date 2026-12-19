package prim

// PNMABAC loads a workload written by the PNM-ABAC prototype's dpuexport tool:
// the DPU arguments, the MRAM input image, and the byte-exact expected output
// region that uPIMulator compares after the kernel finishes.
// data_prep_params = <workload id>; file = <root>/benchmark/PNMABAC/data/w<id>.bin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"uPIMulator/src/abi/encoding"
	"uPIMulator/src/misc"
)

type Pnmabac struct {
	num_dpus int
	args     []byte
	mram     []byte
	out_off  int64
	expect   []byte
}

func pnmStream(b []byte) *encoding.ByteStream {
	s := new(encoding.ByteStream)
	s.Init()
	for _, x := range b {
		s.Append(x)
	}
	return s
}

func (this *Pnmabac) Init(command_line_parser *misc.CommandLineParser) {
	this.num_dpus = int(command_line_parser.IntParameter("num_channels") *
		command_line_parser.IntParameter("num_ranks_per_channel") *
		command_line_parser.IntParameter("num_dpus_per_rank"))
	if this.num_dpus != 1 {
		panic(errors.New("PNMABAC runs on exactly one DPU"))
	}
	id := command_line_parser.DataPrepParams()[0]
	path := filepath.Join(command_line_parser.StringParameter("root_dirpath"),
		"benchmark", "PNMABAC", "data", fmt.Sprintf("w%d.bin", id))
	f, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if string(f[0:4]) != "PNMD" {
		panic(errors.New("bad PNMABAC workload file"))
	}
	p := 8
	rd := func() int {
		v := int(binary.LittleEndian.Uint32(f[p : p+4]))
		p += 4
		return v
	}
	al := rd()
	this.args = f[p : p+al]
	p += al
	ml := rd()
	this.mram = f[p : p+ml]
	p += ml
	this.out_off = int64(rd())
	ol := rd()
	this.expect = f[p : p+ol]
}

func (this *Pnmabac) InputDpuHost(execution int, dpu_id int) map[string]*encoding.ByteStream {
	m := make(map[string]*encoding.ByteStream, 0)
	m["DPU_INPUT_ARGUMENTS"] = pnmStream(this.args)
	return m
}

func (this *Pnmabac) OutputDpuHost(execution int, dpu_id int) map[string]*encoding.ByteStream {
	return make(map[string]*encoding.ByteStream, 0)
}

func (this *Pnmabac) InputDpuMramHeapPointerName(execution int, dpu_id int) (int64, *encoding.ByteStream) {
	return 0, pnmStream(this.mram)
}

func (this *Pnmabac) OutputDpuMramHeapPointerName(execution int, dpu_id int) (int64, *encoding.ByteStream) {
	return this.out_off, pnmStream(this.expect)
}

func (this *Pnmabac) NumExecutions() int {
	return 1
}
