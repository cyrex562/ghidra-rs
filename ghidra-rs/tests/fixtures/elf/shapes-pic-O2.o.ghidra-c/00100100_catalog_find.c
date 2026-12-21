
int catalog_find(char *param_1)

{
  int iVar1;
  int iVar2;
  char *__s1;
  
  __s1 = &catalog;
  iVar2 = 0;
  do {
    iVar1 = strcmp(__s1,param_1);
    if (iVar1 == 0) {
      return iVar2;
    }
    iVar2 = iVar2 + 1;
    __s1 = __s1 + 0x18;
  } while (iVar2 != 3);
  return -1;
}

