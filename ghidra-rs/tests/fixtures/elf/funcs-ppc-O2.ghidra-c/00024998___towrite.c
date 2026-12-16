
int __towrite(FILE *f)

{
  uchar *puVar1;
  int iVar2;
  
  f->mode = f->mode - 1U | f->mode;
  if ((f->flags & 8) == 0) {
    puVar1 = f->buf;
    iVar2 = 0;
    f->wbase = puVar1;
    f->wpos = puVar1;
    f->rend = (uchar *)0x0;
    f->rpos = (uchar *)0x0;
    f->wend = puVar1 + f->buf_size;
  }
  else {
    f->flags = f->flags | 0x20;
    iVar2 = -1;
  }
  return iVar2;
}

