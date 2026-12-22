
int __towrite(FILE *f)

{
  uchar *puVar1;
  
  f->mode = f->mode - 1U | f->mode;
  if ((f->flags & 8) == 0) {
    f->rpos = (uchar *)0x0;
    f->rend = (uchar *)0x0;
    puVar1 = f->buf;
    f->wbase = puVar1;
    f->wpos = puVar1;
    f->wend = puVar1 + f->buf_size;
    return 0;
  }
  f->flags = f->flags | 0x20;
  return -1;
}

