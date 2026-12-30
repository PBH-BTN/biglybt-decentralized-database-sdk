$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $classes = New-Item -ItemType Directory -Force build/classes
    $sources = Get-ChildItem ../sdks/java/src/main/java,src -Recurse -Filter *.java
    javac --release 17 -encoding UTF-8 -d $classes.FullName $sources.FullName
    if ($LASTEXITCODE) { throw 'Compilation failed' }
    jar --create --file build/demo-client-test.jar --main-class ChatApp -C $classes.FullName .
    if ($LASTEXITCODE) { throw 'Packaging failed' }
} finally { Pop-Location }
