
size_t __fwritex(uchar *s,size_t l,FILE *f)

{
  ____u8 dest;
  size_t sVar1;
  int iVar2;
  uchar *puVar3;
  size_t sVar4;
  
                    /* Unresolved local var: size_t i@[???] */
  puVar3 = f->wend;
  if (puVar3 == (uchar *)0x0) {
    iVar2 = __towrite(f);
    if (iVar2 != 0) {
      return 0;
    }
    puVar3 = f->wend;
  }
  dest = f->wpos;
  if ((ulong)((long)puVar3 - (long)dest) < l) {
    sVar1 = (*f->write)(f,s,l);
  }
  else {
    sVar1 = 0;
    if ((-1 < f->lbf) && (l != 0)) {
      puVar3 = s + l;
      sVar1 = l;
      sVar4 = l;
      do {
        puVar3 = puVar3 + -1;
        if (*puVar3 == '\n') {
          sVar4 = (*f->write)(f,s,sVar1);
          if (sVar4 < sVar1) {
            return sVar4;
          }
          dest = f->wpos;
          s = s + sVar1;
          l = l - sVar1;
          goto LAB_010168d8;
        }
        sVar1 = sVar1 - 1;
        sVar4 = sVar4 - 1;
      } while (sVar4 != 0);
      sVar1 = 0;
    }
LAB_010168d8:
    memcpyFast(dest,s,l);
    f->wpos = f->wpos + l;
    sVar1 = sVar1 + l;
  }
  return sVar1;
}

