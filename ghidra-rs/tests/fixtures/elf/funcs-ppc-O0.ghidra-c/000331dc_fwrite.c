
size_t fwrite(void *src,size_t size,size_t nmemb,FILE *f)

{
  int iVar1;
  size_t sVar2;
  size_t l;
  size_t sVar3;
  
                    /* Unresolved local var: size_t l@[???]
                       Unresolved local var: size_t k@[???]
                       Unresolved local var: int __need_unlock@[???] */
  sVar3 = 0;
  if (size != 0) {
    sVar3 = nmemb;
  }
  l = nmemb * size;
  if (f->lock < 0) {
    sVar2 = __fwritex(src,l,f);
  }
  else {
    iVar1 = __lockfile((FILE_conflict *)f);
    sVar2 = __fwritex(src,l,f);
    if (iVar1 != 0) {
      __unlockfile((FILE_conflict *)f);
    }
  }
  if (sVar2 != l) {
    sVar3 = sVar2 / size;
  }
  return sVar3;
}

