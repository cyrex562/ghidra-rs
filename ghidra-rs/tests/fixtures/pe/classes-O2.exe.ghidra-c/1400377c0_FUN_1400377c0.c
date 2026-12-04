
undefined8 FUN_1400377c0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  int iVar3;
  undefined4 extraout_var;
  
  lVar1 = *param_1;
  uVar2 = param_2[1];
  if (uVar2 <= (ulonglong)(param_1[1] - lVar1)) {
    iVar3 = FUN_14000f250(lVar1,*param_2,uVar2);
    if (iVar3 == 0) {
      *param_1 = lVar1 + uVar2;
      return CONCAT71((int7)(CONCAT44(extraout_var,iVar3) >> 8),1);
    }
  }
  return 0;
}

