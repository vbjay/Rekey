#!/bin/sh
# A made-up server for 'rekey demo' (demo-1, demo-2 and demo-3 in docker-compose.yml). It has only its own folder, and runs what the demo puts there:
# 'job' is the command, 'log' what it prints, 'result' its exit code. It ends when the demo is over, or gave no sign of life for two minutes.
cd "${1:-/srv}" || exit 1
rm -f stop
pid=; quiet=0
while [ ! -e stop ] && [ "$quiet" -lt 400 ]; do
  if [ -z "$pid" ] && [ -e job ]; then
    mv job running
    sh ./running > log 2>&1 < /dev/null &
    pid=$!
  elif [ -n "$pid" ] && ! kill -0 "$pid" 2> /dev/null; then
    wait "$pid"; echo $? > result.new
    pid=
    mv result.new result
  fi
  if [ -n "$(find alive -mmin -1 2> /dev/null)" ]; then quiet=0; else quiet=$((quiet + 1)); fi
  sleep 0.3
done
if [ -n "$pid" ]; then kill "$pid" 2> /dev/null; fi
exit 0
