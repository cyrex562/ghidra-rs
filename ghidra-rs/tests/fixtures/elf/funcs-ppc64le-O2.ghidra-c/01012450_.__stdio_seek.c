
off_t ___stdio_seek(FILE *f,off_t off,int whence)

{
  off_t oVar1;
  
                    /* local function entry for global function __stdio_seek at {@address 01012448}
                        */
  oVar1 = _lseek(f->fd,off,whence);
  return oVar1;
}

