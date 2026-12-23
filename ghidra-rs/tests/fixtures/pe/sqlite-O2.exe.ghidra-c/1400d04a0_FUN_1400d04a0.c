
void FUN_1400d04a0(longlong *param_1)

{
  undefined4 uVar1;
  longlong lVar2;
  
  if (*(int *)((longlong)param_1 + 0x1c) != 0) {
    lVar2 = *param_1;
    uVar1 = *(undefined4 *)(lVar2 + 8);
    *(undefined4 *)(lVar2 + 8) = 0;
    FUN_1400d05f0(param_1);
    *(undefined4 *)(lVar2 + 8) = uVar1;
  }
  return;
}

