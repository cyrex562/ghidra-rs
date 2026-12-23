
long sqlite3VdbeAddOpList(long param_1,int param_2,byte *param_3)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  int iVar4;
  long lVar5;
  int *piVar6;
  
  iVar4 = *(int *)(param_1 + 0x98);
  if (*(int *)(param_1 + 0x9c) < iVar4 + param_2) {
    iVar4 = growOpArray();
    if (iVar4 != 0) {
      return 0;
    }
    iVar4 = *(int *)(param_1 + 0x98);
  }
  lVar5 = *(long *)(param_1 + 0x90) + (long)iVar4 * 0x18;
  piVar6 = (int *)(lVar5 + 8);
  iVar4 = param_2;
  do {
    bVar1 = *param_3;
    bVar2 = param_3[1];
    bVar3 = param_3[2];
    *(byte *)(piVar6 + -2) = bVar1;
    piVar6[-1] = (int)(char)bVar2;
    *piVar6 = (int)(char)bVar3;
    if (((sqlite3OpcodeProperty[bVar1] & 1) != 0) && (0 < (char)bVar3)) {
      *piVar6 = *(int *)(param_1 + 0x98) + (int)(char)bVar3;
    }
    bVar1 = param_3[3];
    *(undefined1 *)((long)piVar6 + -7) = 0;
    iVar4 = iVar4 + -1;
    piVar6[2] = 0;
    piVar6[3] = 0;
    param_3 = param_3 + 4;
    piVar6[1] = (int)(char)bVar1;
    *(undefined2 *)((long)piVar6 + -6) = 0;
    piVar6 = piVar6 + 6;
  } while (iVar4 != 0);
  *(int *)(param_1 + 0x98) = *(int *)(param_1 + 0x98) + param_2;
  return lVar5;
}

