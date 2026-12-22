
size_t ___fwritex(uchar *s,size_t l,FILE *f)

{
  int iVar1;
  ____u8 dest;
  size_t sVar2;
  uchar *puVar3;
  size_t sVar4;
  
                    /* local function entry for global function __fwritex at {@address 01014d28} */
  puVar3 = f->wend;
  if (puVar3 == (uchar *)0x0) {
    iVar1 = __towrite(f);
    if (iVar1 != 0) {
      return 0;
    }
    puVar3 = f->wend;
  }
  dest = f->wpos;
  if ((ulong)((long)puVar3 - (long)dest) < l) {
    sVar2 = (*f->write)(f,s,l);
  }
  else {
    sVar2 = 0;
    if ((-1 < f->lbf) && (l != 0)) {
      puVar3 = s + l;
      sVar2 = l;
      sVar4 = l;
      do {
        puVar3 = puVar3 + -1;
        if (*puVar3 == '\n') {
                    /* Unresolved local var: size_t n@[???] */
          sVar4 = (*f->write)(f,s,sVar2);
          if (sVar4 < sVar2) {
            return sVar4;
          }
          dest = f->wpos;
          s = s + sVar2;
          l = l - sVar2;
          goto LAB_01014e38;
        }
        sVar2 = sVar2 - 1;
        sVar4 = sVar4 - 1;
      } while (sVar4 != 0);
      sVar2 = 0;
    }
LAB_01014e38:
    memcpyFast(dest,s,l);
    f->wpos = f->wpos + l;
    sVar2 = sVar2 + l;
  }
  return sVar2;
}

