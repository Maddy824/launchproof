Output docs/demo.gif
Set Shell "bash"
Set FontSize 18
Set Width 1280
Set Height 560
Set Framerate 15
Set TypingSpeed 0ms
Hide
Type 'unset PROMPT_COMMAND; export PS1="$ "; work=$(mktemp -d /tmp/launchproof-demo.XXXXXX); cp -R examples skills "$work/"; cd "$work"; clear'
Enter
Sleep 500ms
Show
Type "python3 examples/run_fixture.py --fixture-dir fixture"
Enter
Sleep 3s
Type "python3 skills/launch-check/scripts/launch_check.py fixture --run --no-report | sed -n '1,3p'"
Enter
Sleep 8s
Hide
Type 'cd /tmp; rm -rf -- "$work"'
Enter
