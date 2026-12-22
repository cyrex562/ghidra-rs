
undefined8 sqlite3ExprCheckIN(long *param_1,long param_2)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  uint uVar4;
  int iVar5;
  
  pcVar3 = *(char **)(param_2 + 0x10);
  cVar1 = *pcVar3;
  if (cVar1 == -0x51) {
    cVar1 = pcVar3[2];
  }
  uVar4 = *(uint *)(param_2 + 4) & 0x800;
  if (cVar1 == -0x50) {
    iVar5 = **(int **)(pcVar3 + 0x20);
  }
  else {
    if (cVar1 != -0x77) {
      if (uVar4 == 0) {
        return 0;
      }
      if (*(char *)(*param_1 + 99) != '\0') {
        return 0;
      }
      iVar5 = 1;
      goto LAB_0043a24d;
    }
    iVar5 = **(int **)(*(long *)(pcVar3 + 0x20) + 0x20);
  }
  if ((uVar4 == 0) || (*(char *)(*param_1 + 99) != '\0')) {
    if (iVar5 == 1) {
      return 0;
    }
    if ((pcVar3[5] & 8U) == 0) {
      sqlite3ErrorMsg(param_1,"row value misused");
      return 1;
    }
    if ((int)param_1[6] == 0) {
      sqlite3ErrorMsg(param_1,"sub-select returns %d columns - expected %d",
                      **(undefined4 **)(*(long *)(pcVar3 + 0x20) + 0x20),1);
      return 1;
    }
    return 1;
  }
LAB_0043a24d:
  iVar2 = **(int **)(*(long *)(param_2 + 0x20) + 0x20);
  if (iVar2 == iVar5) {
    return 0;
  }
  if ((int)param_1[6] == 0) {
    sqlite3ErrorMsg(param_1,"sub-select returns %d columns - expected %d",iVar2,iVar5);
  }
  return 1;
}

