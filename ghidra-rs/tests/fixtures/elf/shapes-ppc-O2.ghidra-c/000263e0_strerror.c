
char * strerror(int e)

{
  int unaff__r2;
  char *pcVar1;
  int iVar2;
  
                    /* Unresolved local var: char * s@[???] */
  iVar2 = 0;
  if ((uint)e < 0x84) {
    iVar2 = e;
  }
  pcVar1 = __lctrans("No error information" + errmsgidx[iVar2],
                     *(__locale_map **)(*(int *)(unaff__r2 + -0x7018) + 0x14));
  return pcVar1;
}

