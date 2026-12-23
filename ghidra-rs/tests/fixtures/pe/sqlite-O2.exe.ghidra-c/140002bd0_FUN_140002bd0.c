
longlong FUN_140002bd0(ulonglong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)param_1 < 1 || (int)uVar1 != 0) {
    return 0;
  }
  lVar2 = FUN_140002c10(param_1 & 0xffffffff);
  return lVar2;
}

