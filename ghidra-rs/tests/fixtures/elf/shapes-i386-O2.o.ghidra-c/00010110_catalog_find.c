
int catalog_find(char *param_1)

{
  int iVar1;
  
  iVar1 = strcmp((char *)0x1012d,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp((char *)0x10145,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar1 = strcmp((char *)0x1015d,param_1);
      iVar1 = (uint)(iVar1 == 0) * 3 + -1;
    }
  }
  return iVar1;
}

