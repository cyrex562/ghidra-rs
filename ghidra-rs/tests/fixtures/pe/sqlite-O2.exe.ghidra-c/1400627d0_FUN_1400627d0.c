
void FUN_1400627d0(longlong *param_1,int *param_2,int *param_3)

{
  int iVar1;
  
  if (param_2 == (int *)0x0) {
    if (param_3 != (int *)0x0) {
      FUN_140055d40(*param_1,param_3);
      return;
    }
  }
  else {
    iVar1 = *param_2;
    *(int **)(param_2 + (longlong)iVar1 * 0x1c + -2) = param_3;
    *(byte *)(param_2 + (longlong)iVar1 * 0x1c + -10) =
         *(byte *)(param_2 + (longlong)iVar1 * 0x1c + -10) | 4;
  }
  return;
}

