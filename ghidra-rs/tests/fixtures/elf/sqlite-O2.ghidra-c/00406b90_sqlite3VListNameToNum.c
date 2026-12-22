
undefined4 sqlite3VListNameToNum(long param_1,char *param_2,int param_3)

{
  char *__s1;
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  if (param_1 == 0) {
    return 0;
  }
  iVar4 = 2;
  iVar2 = *(int *)(param_1 + 4);
  while( true ) {
    lVar1 = (long)iVar4 * 4 + 8;
    __s1 = (char *)(param_1 + lVar1);
    iVar3 = strncmp(__s1,param_2,(long)param_3);
    if ((iVar3 == 0) && (__s1[param_3] == '\0')) break;
    iVar4 = iVar4 + *(int *)(param_1 + -4 + lVar1);
    if (iVar2 <= iVar4) {
      return 0;
    }
  }
  return *(undefined4 *)(param_1 + (long)iVar4 * 4);
}

