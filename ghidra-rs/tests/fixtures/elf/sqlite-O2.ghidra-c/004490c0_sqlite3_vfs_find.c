
char * sqlite3_vfs_find(char *param_1)

{
  long *plVar1;
  char *pcVar2;
  int iVar3;
  char *pcVar4;
  
  iVar3 = sqlite3_initialize();
  if (iVar3 != 0) {
    return (char *)0x0;
  }
  pcVar4 = vfsList;
  pcVar2 = param_1;
  if (vfsList != (char *)0x0) {
    while ((pcVar2 != (char *)0x0 && (iVar3 = strcmp(param_1,*(char **)(pcVar4 + 0x18)), iVar3 != 0)
           )) {
      plVar1 = (long *)(pcVar4 + 0x10);
      pcVar4 = (char *)*plVar1;
      pcVar2 = (char *)*plVar1;
    }
  }
  return pcVar4;
}

