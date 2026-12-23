
void FUN_14000dfe0(undefined8 *param_1,ulonglong param_2)

{
  longlong *plVar1;
  int iVar2;
  
  plVar1 = (longlong *)*param_1;
  if (param_2 <= (ulonglong)(longlong)*(int *)(plVar1[5] + 0x88)) {
    if (((*(byte *)((longlong)plVar1 + 9) & 0x24) != 0) || ((int)plVar1[4] != 0)) {
      FUN_140032b50(plVar1);
    }
    *(undefined2 *)(plVar1 + 1) = 0x4010;
    iVar2 = (int)param_2;
    if (iVar2 < 1) {
      iVar2 = 0;
    }
    *(undefined4 *)((longlong)plVar1 + 0xc) = 0;
    *(int *)plVar1 = iVar2;
    *(undefined1 *)((longlong)plVar1 + 10) = 1;
    plVar1[2] = 0;
  }
  return;
}

