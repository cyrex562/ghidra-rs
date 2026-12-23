
void FUN_1400057f0(longlong *param_1,int param_2,undefined1 param_3)

{
  uint uVar1;
  uint uVar2;
  
  if ((longlong)(ulonglong)*(uint *)(param_1 + 2) <=
      (longlong)((longlong)param_2 + (ulonglong)*(uint *)(param_1 + 3))) {
    param_2 = FUN_140005910(param_1,param_2);
  }
  if (0 < param_2) {
    uVar2 = param_2 + 1;
    do {
      uVar1 = *(uint *)(param_1 + 3);
      *(uint *)(param_1 + 3) = uVar1 + 1;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar1) = param_3;
      uVar2 = uVar2 - 1;
    } while (1 < uVar2);
  }
  return;
}

