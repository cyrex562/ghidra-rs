
ulong exprVectorRegister_constprop_0
                (undefined8 param_1,char *param_2,int param_3,int param_4,undefined8 *param_5,
                undefined8 param_6)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  ulong uVar4;
  char *pcVar5;
  
  cVar1 = *param_2;
  if (cVar1 == -0x51) {
    pcVar5 = param_2;
    if (param_2[2] == -0x50) {
      if (1 < **(int **)(param_2 + 0x20)) {
        pcVar5 = *(char **)(*(int **)(param_2 + 0x20) + (long)param_3 * 6 + 2);
      }
    }
    else if ((param_2[2] == -0x77) && (1 < **(int **)(*(long *)(param_2 + 0x20) + 0x20))) {
      pcVar5 = *(char **)(*(int **)(*(long *)(param_2 + 0x20) + 0x20) + (long)param_3 * 6 + 2);
    }
    iVar2 = *(int *)(param_2 + 0x2c);
    *param_5 = pcVar5;
    return (ulong)(uint)(iVar2 + param_3);
  }
  if (cVar1 == -0x77) {
    *param_5 = *(undefined8 *)
                (*(long *)(*(long *)(param_2 + 0x20) + 0x20) + (long)param_3 * 0x18 + 8);
    return (ulong)(uint)(param_3 + param_4);
  }
  if (cVar1 == -0x50) {
    uVar3 = *(undefined8 *)(*(long *)(param_2 + 0x20) + (long)param_3 * 0x18 + 8);
    *param_5 = uVar3;
    uVar4 = sqlite3ExprCodeTemp(param_1,uVar3,param_6);
    return uVar4;
  }
  return 0;
}

