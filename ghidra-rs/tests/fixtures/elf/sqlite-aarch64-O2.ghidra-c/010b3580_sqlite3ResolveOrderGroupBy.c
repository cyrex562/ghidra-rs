
undefined8 sqlite3ResolveOrderGroupBy(long *param_1,long param_2,int *param_3,undefined8 param_4)

{
  bool bVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  ushort *puVar6;
  
  if (param_3 == (int *)0x0) {
    return 0;
  }
  if ((*(char *)(*param_1 + 99) == '\0') && (*(byte *)((long)param_1 + 0x10c) < 2)) {
    iVar3 = *param_3;
    if (*(int *)(*param_1 + 0x90) < iVar3) {
      sqlite3ErrorMsg(param_1,"too many terms in %s BY clause",param_4);
      return 1;
    }
    if (0 < iVar3) {
      piVar5 = *(int **)(param_2 + 0x20);
      puVar6 = (ushort *)(param_3 + 7);
      iVar4 = 1;
      do {
        uVar2 = *puVar6;
        if (uVar2 != 0) {
          if (*piVar5 < (int)(uint)uVar2) {
            sqlite3ErrorMsg(param_1,"%r %s BY term out of range - should be between 1 and %d",iVar4,
                            param_4);
            return 1;
          }
          resolveAlias(param_1,piVar5,uVar2 - 1,*(undefined8 *)(puVar6 + -10),0);
          iVar3 = *param_3;
        }
        puVar6 = puVar6 + 0xc;
        bVar1 = iVar4 < iVar3;
        iVar4 = iVar4 + 1;
      } while (bVar1);
      return 0;
    }
  }
  return 0;
}

