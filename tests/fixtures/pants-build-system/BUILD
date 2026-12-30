shell_sources(name="scripts")

package_shell_command(
    name="app",
    command="mkdir -p out && cp app.sh out/run && chmod +x out/run",
    tools=["mkdir", "cp", "chmod"],
    execution_dependencies=[":scripts"],
    output_files=["out/run"],
)
