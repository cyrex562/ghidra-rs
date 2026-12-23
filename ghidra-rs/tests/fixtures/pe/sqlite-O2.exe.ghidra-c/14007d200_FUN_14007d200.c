
undefined8 FUN_14007d200(longlong *param_1,longlong param_2)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  char *pcVar4;
  
  pcVar1 = *(char **)(param_2 + 0x10);
  cVar2 = *pcVar1;
  if (cVar2 == -0x51) {
    cVar2 = pcVar1[2];
  }
  pcVar4 = pcVar1;
  if (cVar2 != -0x50) {
    iVar3 = 1;
    if (cVar2 != -0x77) goto LAB_14007d23d;
    pcVar4 = *(char **)(pcVar1 + 0x20);
  }
  iVar3 = **(int **)(pcVar4 + 0x20);
LAB_14007d23d:
  if (((*(byte *)(param_2 + 5) & 8) == 0) || (*(char *)(*param_1 + 99) != '\0')) {
    if (iVar3 == 1) {
      return 0;
    }
    if ((pcVar1[5] & 8U) == 0) {
      FUN_1400117e0(param_1);
      return 1;
    }
    iVar3 = (int)param_1[6];
  }
  else {
    if (iVar3 == **(int **)(*(longlong *)(param_2 + 0x20) + 0x20)) {
      return 0;
    }
    iVar3 = (int)param_1[6];
  }
  if (iVar3 == 0) {
    FUN_1400117e0(param_1);
    return 1;
  }
  return 1;
}

