
void FUN_14004fa50(undefined8 *param_1)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  int *piVar4;
  
  piVar4 = (int *)(param_1 + 3);
  iVar2 = *(int *)((longlong)param_1 + 0x14);
  lVar3 = (longlong)iVar2;
  do {
    if (*piVar4 != -1) {
      *piVar4 = *piVar4 + 1;
      return;
    }
    *piVar4 = 0;
    piVar4 = piVar4 + 1;
  } while (piVar4 < (int *)((longlong)param_1 + lVar3 * 4 + 0x18));
  puVar1 = param_1;
  if (*(int *)((longlong)param_1 + 0xc) <= iVar2) {
    puVar1 = FUN_140051ef0(*(int *)(param_1 + 1) + 1);
    FUN_140010230(puVar1 + 2,param_1 + 2,(longlong)*(int *)((longlong)param_1 + 0x14) * 4 + 8);
    FUN_140052090(param_1);
    iVar2 = *(int *)((longlong)puVar1 + 0x14);
    lVar3 = (longlong)iVar2;
  }
  *(int *)((longlong)puVar1 + 0x14) = iVar2 + 1;
  *(undefined4 *)((longlong)puVar1 + lVar3 * 4 + 0x18) = 1;
  return;
}

