
long sqlite3_vfs_find(char *param_1)

{
  int iVar1;
  long lVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    lVar2 = vfsList;
    if (param_1 != (char *)0x0) {
      while ((lVar2 != 0 && (iVar1 = strcmp(param_1,*(char **)(lVar2 + 0x18)), iVar1 != 0))) {
        lVar2 = *(long *)(lVar2 + 0x10);
      }
    }
  }
  else {
    lVar2 = 0;
  }
  return lVar2;
}

