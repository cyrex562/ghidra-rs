
long catalog_find(c_char *param_1)

{
  c_int cVar1;
  int iVar2;
  
  cVar1 = strcmp(&catalog,param_1);
  if (cVar1 == 0) {
    iVar2 = 0;
  }
  else {
    cVar1 = strcmp(&DAT_01038930,param_1);
    if (cVar1 == 0) {
      iVar2 = 1;
    }
    else {
      cVar1 = strcmp((c_char *)s_washer_01038948,param_1);
      iVar2 = -1;
      if (cVar1 == 0) {
        iVar2 = 2;
      }
    }
  }
  return (long)iVar2;
}

