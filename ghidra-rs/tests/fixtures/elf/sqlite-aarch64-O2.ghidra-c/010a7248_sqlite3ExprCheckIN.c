
undefined8 sqlite3ExprCheckIN(long *param_1,long param_2)

{
  int iVar1;
  char cVar2;
  int iVar3;
  char *pcVar4;
  char *pcVar5;
  
  pcVar4 = *(char **)(param_2 + 0x10);
  cVar2 = *pcVar4;
  if (cVar2 == -0x51) {
    cVar2 = pcVar4[2];
  }
  pcVar5 = pcVar4;
  if (cVar2 != -0x50) {
    if (cVar2 != -0x77) {
      iVar3 = 1;
      goto LAB_010a7284;
    }
    pcVar5 = *(char **)(pcVar4 + 0x20);
  }
  iVar3 = **(int **)(pcVar5 + 0x20);
LAB_010a7284:
  if (((*(byte *)(param_2 + 5) >> 3 & 1) == 0) || (*(char *)(*param_1 + 99) != '\0')) {
    if (iVar3 == 1) {
      return 0;
    }
    if (((byte)pcVar4[5] >> 3 & 1) == 0) {
      sqlite3ErrorMsg(param_1,"row value misused");
      return 1;
    }
    if ((int)param_1[6] != 0) {
      return 1;
    }
    iVar3 = 1;
    iVar1 = **(int **)(*(long *)(pcVar4 + 0x20) + 0x20);
  }
  else {
    iVar1 = **(int **)(*(long *)(param_2 + 0x20) + 0x20);
    if (iVar3 == iVar1) {
      return 0;
    }
    if ((int)param_1[6] != 0) {
      return 1;
    }
  }
  sqlite3ErrorMsg(param_1,"sub-select returns %d columns - expected %d",iVar1,iVar3);
  return 1;
}

