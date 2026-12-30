project('hello', 'c')
src = meson.current_source_dir()
run_command('sh', '-c', 'mkdir -p "$1/out" && cp "$1/app.sh" "$1/out/run"', 'sh', src, check: true)
