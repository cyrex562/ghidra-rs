
off_t __stdio_seek(FILE *f,off_t off,int whence)

{
  off_t oVar1;
  
  oVar1 = FUN_01016d44((long)f->fd,off,(long)whence);
  return oVar1;
}

