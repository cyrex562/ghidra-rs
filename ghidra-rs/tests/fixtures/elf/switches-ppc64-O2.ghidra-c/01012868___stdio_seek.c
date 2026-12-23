
off_t __stdio_seek(FILE *f,off_t off,int whence)

{
  off_t oVar1;
  
  oVar1 = FUN_010156c4((long)f->fd,off,(long)whence);
  return oVar1;
}

