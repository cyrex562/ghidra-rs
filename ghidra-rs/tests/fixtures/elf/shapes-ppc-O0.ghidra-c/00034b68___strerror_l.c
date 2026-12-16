
char * __strerror_l(int e,locale_t loc)

{
  char *pcVar1;
  int iVar2;
  
                    /* Unresolved local var: char * s@[???] */
  iVar2 = 0;
  if ((uint)e < 0x84) {
    iVar2 = e;
  }
  pcVar1 = __lctrans("No error information" + errmsgidx[iVar2],loc->cat[5]);
  return pcVar1;
}

