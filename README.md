# tankzip

Back in the days I've created [zipfix](http://github.com/TheZ3ro/zipfix) to extract ZIP entries from archives with a valid Centra Directory but missing/corrupted Local Headers.

This project instead targets a different problem, extracting ZIP entries from archives that do not have a Central Directory.

## Usage

```bash
go build -o tankzip main.go
./tankzip file.zip outdir
```