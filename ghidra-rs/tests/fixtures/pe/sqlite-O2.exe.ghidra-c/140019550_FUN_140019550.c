
undefined4 FUN_140019550(longlong param_1,uint param_2,int param_3)

{
  undefined4 uVar1;
  ulonglong uVar2;
  int iVar3;
  
  uVar1 = 0xffffffff;
  if (param_2 < 0xc) {
    uVar2 = (ulonglong)param_2;
    uVar1 = *(undefined4 *)(param_1 + 0x88 + uVar2 * 4);
    if (-1 < param_3) {
      iVar3 = *(int *)(&DAT_1400fdc60 + uVar2 * 4);
      if (param_3 < *(int *)(&DAT_1400fdc60 + uVar2 * 4)) {
        iVar3 = param_3;
      }
      *(int *)(param_1 + 0x88 + uVar2 * 4) = iVar3;
    }
  }
  return uVar1;
}

