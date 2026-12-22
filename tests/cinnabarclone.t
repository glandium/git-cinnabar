#!/usr/bin/env cram

  $ PATH=$TESTDIR/..:$PATH

Test repository setup.

  $ n=0
  $ create() {
  >   echo $1 > $1
  >   hg add $1
  >   hg commit -q -m $1 -u nobody -d "$n 0"
  >   n=$(expr $n + 1)
  > }

  $ hg init repo
  $ REPO=$(pwd)/repo

  $ cd repo
  $ for f in a b; do create $f; done
  $ hg update -q -r 0
  $ create c
  $ cd ..

  $ hg -R $REPO log -G --template '{node} {branch} {desc}'
  @  ae078ae353a9b004afbd6fd6e5e7a5a0a48a4307 default c
  |
  | o  636e60525868096cbdc961870493510558f41d2f default b
  |/
  o  f92470d7f6966a39dfbced6a525fe81ebf5c37b9 default a
  
Create a cinnabar clone of the partial repository

  $ git -c fetch.prune=true clone -n -q hg::$REPO cinnabarclone-incr
  $ git -C cinnabarclone-incr bundle create ../cinnabarclone-incr.git refs/cinnabar/metadata

  $ cd repo
  $ create d
  $ hg update -q -r 2
  $ hg branch -q foo
  $ for f in e f; do create $f; done
  $ cd ..

  $ hg -R $REPO log -G --template '{node} {branch} {desc}'
  @  312a5a9c675e3ce302a33bd4605205a6be36d561 foo f
  |
  o  872d4a0c72d8c2b915a4d85b4f31ca4a12c882eb foo e
  |
  | o  7937e1a594596ae25c637d317503d775767671b5 default d
  |/
  o  ae078ae353a9b004afbd6fd6e5e7a5a0a48a4307 default c
  |
  | o  636e60525868096cbdc961870493510558f41d2f default b
  |/
  o  f92470d7f6966a39dfbced6a525fe81ebf5c37b9 default a
  
Create a cinnabar clone of the full repository.

  $ git -c fetch.prune=true clone -n -q hg::$REPO cinnabarclone-full
  $ git -C cinnabarclone-full bundle create ../cinnabarclone-full.git refs/cinnabar/metadata

Ensure the repository looks like what we assume further below.

  $ cat > expected_clone <<EOF
  > 5c5b259d3c128f3d7b50ce3bd5c9eaafd8d17611	HEAD
  > d04f6df4abe2870ceb759263ee6aaa9241c4f93c	refs/heads/branches/default/636e60525868096cbdc961870493510558f41d2f
  > 5c5b259d3c128f3d7b50ce3bd5c9eaafd8d17611	refs/heads/branches/default/tip
  > 23bcc26b9fea7e37426260465bed35eac54af5e1	refs/heads/branches/foo/tip
  > EOF

  $ check_clone() {
  >   git -C $1 ls-remote hg::$REPO | diff -u - expected_clone
  > }

  $ check_clone cinnabarclone-full

Incremental cinnabarclone with git http smart protocol

  $ cat > $REPO/.hg/hgrc <<EOF
  > [extensions]
  > x = $TESTDIR/../CI/hg-serve-exec.py
  > cinnabarclone = $TESTDIR/../mercurial/cinnabarclone.py
  > [web]
  > accesslog = $CRAMTMP/accesslog
  > errorlog = /dev/null
  > [serve]
  > other =
  > EOF

Testing error conditions:

- Git server does not listen.
TODO: Ideally, the error message would say the server could not be connected to.

  $ echo git://localhost/foo > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from git://localhost/foo
  \r (no-eol) (esc)
  ERROR Could not find cinnabar metadata
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- HTTP server does not listen.

  $ echo http://localhost:8080/ > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/
  \r (no-eol) (esc)
  ERROR unable to access 'http://localhost:8080/': Failed to connect to localhost port 8080.* (re)
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- Server listens but does not serve a repository or bundle
TODO: git errors are repeating. They also lack newlines before git 2.53.0.

  $ sed -i.bak '/other/s/=.*/= git/' $REPO/.hg/hgrc
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git 2>&1 | sed -E -f $TESTDIR/git-http-backend-workaround.sed
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/
  Not a git repository: '.*/cinnabarclone.t' (re)
  Not a git repository: '.*/cinnabarclone.t' (re)
  Request not supported: '.*/cinnabarclone.t/'.* (re)
  \r (no-eol) (esc)
  ERROR Could not find cinnabar metadata
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- cinnabarclone points to a non-existing server.

  $ echo http://this.cannot.possibly.exist.invalid-tld/ > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://this.cannot.possibly.exist.invalid-tld/
  \r (no-eol) (esc)
  ERROR unable to access 'http://this.cannot.possibly.exist.invalid-tld/': Could not resolve host: this.cannot.possibly.exist.invalid-tld
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- cinnabarclone points to an url with unsupported protocol.

  $ echo ftp://this.cannot.possibly.exist.invalid-tld/ > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  \r (no-eol) (esc)
  WARNING Server advertizes cinnabarclone but provided a non http/https git repository. Skipping.
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- cinnabarclone points to a file path

  $ echo /this/cannot/possibly/exist/invalid-dir/ > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  \r (no-eol) (esc)
  WARNING Server advertizes cinnabarclone but provided a non http/https git repository. Skipping.
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- Server listens, but serves a non-cinnabar repository.

  $ git init --object-format=sha1 -q non-cinnabar
  $ git -C non-cinnabar fetch -q ../cinnabarclone-incr refs/remotes/origin/*:refs/remotes/origin/*
  $ echo http://localhost:8080/non-cinnabar > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/non-cinnabar
  \r (no-eol) (esc)
  ERROR Could not find cinnabar metadata
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- Server listens, but serves a 404.

  $ sed -i.bak '/other/s/=.*/= http/' $REPO/.hg/hgrc
  $ echo http://localhost:8080/non-existing.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/non-existing.git
  \r (no-eol) (esc)
  ERROR unable to access 'http://localhost:8080/non-existing.git': The requested URL returned error: 404
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- Server listens, but serves a non-bundle file.

  $ echo foo > not-bundle.git
  $ echo http://localhost:8080/not-bundle.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/not-bundle.git
  \r (no-eol) (esc)
  ERROR Could not find cinnabar metadata
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

- Server listens, but serves a truncated bundle file.

  $ dd if=cinnabarclone-full.git of=truncated.git bs=1024 count=1 2>/dev/null
  $ echo http://localhost:8080/truncated.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/truncated.git
  fatal: early EOF
  \r (no-eol) (esc)
  ERROR Failed to fetch cinnabar metadata.
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.

  $ check_clone repo-git
  $ rm -rf repo-git

TODO: old (unsupported) cinnabar metadata
TODO: cinnabar metadata from a different repo

Now test working setups.

First, a full clone.

  $ > $CRAMTMP/accesslog

  $ echo http://localhost:8080/cinnabarclone-full.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/cinnabarclone-full.git

  $ grep -q cmd=getbundle $CRAMTMP/accesslog
  [1]

  $ check_clone repo-git
  $ rm -rf repo-git

Then, a partial clone.

  $ > $CRAMTMP/accesslog

  $ echo http://localhost:8080/cinnabarclone-incr.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/cinnabarclone-incr.git

  $ grep -q cmd=getbundle $CRAMTMP/accesslog

  $ check_clone repo-git
  $ rm -rf repo-git

Same thing, with git repositories rather than bundles.

  $ sed -i.bak '/other/s/=.*/= git/' $REPO/.hg/hgrc

First, a full clone.

  $ > $CRAMTMP/accesslog

  $ echo http://localhost:8080/cinnabarclone-full > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/cinnabarclone-full

  $ grep -q cmd=getbundle $CRAMTMP/accesslog
  [1]

  $ check_clone repo-git
  $ rm -rf repo-git

Then, a partial clone.

  $ > $CRAMTMP/accesslog

  $ echo http://localhost:8080/cinnabarclone-incr > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/cinnabarclone-incr

  $ grep -q cmd=getbundle $CRAMTMP/accesslog

  $ check_clone repo-git
  $ rm -rf repo-git

Same thing again, with a git daemon.

  $ sed -i.bak '/other/s/=.*/=/' $REPO/.hg/hgrc

First, a full clone.

  $ > $CRAMTMP/accesslog

  $ echo git://localhost/cinnabarclone-full > $REPO/.hg/cinnabar.manifest
  $ git daemon --export-all --pid-file=git-daemon.pid --detach --base-path=$PWD $PWD
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from git://localhost/cinnabarclone-full

  $ grep -q cmd=getbundle $CRAMTMP/accesslog
  [1]

  $ check_clone repo-git
  $ rm -rf repo-git

Then, a partial clone.

  $ > $CRAMTMP/accesslog

  $ echo git://localhost/cinnabarclone-incr > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from git://localhost/cinnabarclone-incr

  $ grep -q cmd=getbundle $CRAMTMP/accesslog

  $ check_clone repo-git
  $ rm -rf repo-git

Kill git daemon.

  $ kill $(cat git-daemon.pid)

Git config takes precedence over whatever the mercurial server might say

  $ > $CRAMTMP/accesslog

  $ sed -i.bak '/other/s/=.*/= http/' $REPO/.hg/hgrc
  $ echo http://this.cannot.possibly.exist.invalid-tld/ > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true -c cinnabar.clone=http://localhost:8080/cinnabarclone-full.git clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from http://localhost:8080/cinnabarclone-full.git

  $ grep -q cmd=getbundle $CRAMTMP/accesslog
  [1]

  $ check_clone repo-git
  $ rm -rf repo-git

Can disable via git config

  $ > $CRAMTMP/accesslog

  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true -c cinnabar.clone= clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...

  $ grep -q cmd=getbundle $CRAMTMP/accesslog

  $ check_clone repo-git
  $ rm -rf repo-git

Git configuration allows using a local bundle file.

  $ > $CRAMTMP/accesslog

  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true -c cinnabar.clone=$PWD/cinnabarclone-full.git clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  Fetching cinnabar metadata from file://.*/cinnabarclone-full.git (re)

  $ grep -q cmd=getbundle $CRAMTMP/accesslog
  [1]

  $ check_clone repo-git
  $ rm -rf repo-git

Cannot use a file in the server cinnabarclone manifest.

  $ echo file://$PWD/cinnabarclone-full.git > $REPO/.hg/cinnabar.manifest
  $ hg -R $REPO serve-and-exec -- git -c fetch.prune=true clone -n hg::http://localhost:8000/ repo-git
  Cloning into 'repo-git'...
  \r (no-eol) (esc)
  WARNING Server advertizes cinnabarclone but provided a non http/https git repository. Skipping.
  \r (no-eol) (esc)
  WARNING Falling back to normal clone.
