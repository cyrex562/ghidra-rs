
ulonglong FUN_1400257b0(longlong param_1,int param_2,longlong *param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  
  if ((param_2 < *(int *)(param_1 + 0x28)) &&
     (lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x30) + (longlong)param_2 * 8), *param_3 = lVar1
     , lVar1 != 0)) {
    return 0;
  }
  uVar2 = FUN_140025900(param_1,param_2,param_3);
  return uVar2;
}

