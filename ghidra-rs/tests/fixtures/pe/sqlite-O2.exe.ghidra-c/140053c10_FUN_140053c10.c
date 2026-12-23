
ulonglong FUN_140053c10(byte *param_1,uint param_2,uint param_3,longlong *param_4)

{
  uint uVar1;
  ulonglong uVar2;
  undefined4 extraout_var;
  
  uVar2 = 4;
  if (*param_1 != 1) {
    uVar2 = FUN_140045e00(param_1);
    if ((int)uVar2 == 0) {
      uVar1 = FUN_14002d250((longlong)param_1,param_2,(ulonglong)param_3,param_4,0);
      uVar2 = CONCAT44(extraout_var,uVar1);
    }
  }
  return uVar2;
}

