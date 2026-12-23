
void _close_file(FILE *f)

{
                    /* local function entry for global function close_file at {@address 01015034} */
  if (f == (FILE *)0x0) {
    return;
  }
  if (-1 < f->lock) {
    __lockfile(f);
  }
  if (f->wpos != f->wbase) {
    (*f->write)(f,(uchar *)0x0,0);
  }
  if (f->rpos != f->rend) {
    (*f->seek)(f,(long)f->rpos - (long)f->rend,1);
  }
  return;
}

