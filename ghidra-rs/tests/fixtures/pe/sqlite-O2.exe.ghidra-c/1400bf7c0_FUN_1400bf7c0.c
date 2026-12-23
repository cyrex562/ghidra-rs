
void FUN_1400bf7c0(longlong *param_1,longlong *param_2)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  
  if (param_2 != (longlong *)0x0) {
    iVar3 = (int)param_1[0x13];
    if (iVar3 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar3 + 1;
      lVar2 = param_1[0x12];
      puVar1 = (undefined8 *)(lVar2 + (longlong)iVar3 * 0x18);
      *puVar1 = 0x74;
      puVar1[1] = 1;
      *(undefined8 *)(lVar2 + 0x10 + (longlong)iVar3 * 0x18) = 0;
    }
    else {
      iVar3 = FUN_1400535b0((longlong)param_1,0x74,0,1,0);
    }
    if (*(char *)(*param_1 + 99) == '\0') {
      if (iVar3 < 0) {
        iVar3 = (int)param_1[0x13] + -1;
      }
      FUN_1400537b0(param_1,(longlong)iVar3 * 0x18 + param_1[0x12],param_2,0);
    }
    iVar3 = (int)param_1[0x13];
    if (iVar3 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar3 + 1;
      lVar2 = param_1[0x12];
      puVar1 = (undefined8 *)(lVar2 + (longlong)iVar3 * 0x18);
      *puVar1 = 0x100000052;
      puVar1[1] = 1;
      *(undefined8 *)(lVar2 + 0x10 + (longlong)iVar3 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)param_1,0x52,1,1,0);
    }
  }
  return;
}

