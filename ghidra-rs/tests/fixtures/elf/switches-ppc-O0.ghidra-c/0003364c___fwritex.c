
size_t __fwritex(uchar *s,size_t l,FILE *f)

{
  size_t sVar1;
  ____u8 dest;
  int iVar2;
  size_t sVar3;
  uchar *puVar4;
  
                    /* Unresolved local var: size_t i@[???] */
  puVar4 = f->wend;
  if (puVar4 == (uchar *)0x0) {
    iVar2 = __towrite(f);
    if (iVar2 != 0) {
      return 0;
    }
    puVar4 = f->wend;
  }
  dest = f->wpos;
  if ((uint)((int)puVar4 - (int)dest) < l) {
    sVar1 = (*f->write)(f,s,l);
  }
  else {
    if ((-1 < f->lbf) && (l != 0)) {
      puVar4 = s + l;
      sVar1 = l;
      sVar3 = l;
      do {
        puVar4 = puVar4 + -1;
        if (*puVar4 == '\n') {
                    /* Unresolved local var: size_t n@[???] */
          sVar3 = (*f->write)(f,s,sVar1);
          if (sVar3 < sVar1) {
            return sVar3;
          }
          dest = f->wpos;
          s = s + sVar1;
          l = l - sVar1;
          goto LAB_000336ec;
        }
        sVar1 = sVar1 - 1;
        sVar3 = sVar3 - 1;
      } while (sVar3 != 0);
    }
    sVar1 = 0;
LAB_000336ec:
    memcpyFast(dest,s,l);
    f->wpos = f->wpos + l;
    sVar1 = sVar1 + l;
  }
  return sVar1;
}

