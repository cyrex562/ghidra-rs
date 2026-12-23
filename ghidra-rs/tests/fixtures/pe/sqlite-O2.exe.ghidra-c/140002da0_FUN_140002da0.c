
longlong FUN_140002da0(longlong param_1,ulonglong param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar1 != 0) {
    return 0;
  }
  uVar3 = 0;
  if (0 < (int)param_2) {
    uVar3 = param_2 & 0xffffffff;
  }
  lVar2 = FUN_140002de0(param_1,uVar3);
  return lVar2;
}

