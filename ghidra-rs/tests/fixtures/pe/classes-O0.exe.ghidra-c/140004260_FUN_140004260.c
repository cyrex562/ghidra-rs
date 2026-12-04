
undefined8 FUN_140004260(longlong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  bool bVar1;
  ulonglong uVar2;
  undefined8 local_10;
  
  uVar2 = param_2;
  bVar1 = FUN_1400042c0(param_2);
  if (bVar1) {
    local_10 = FUN_140007780(param_1 << 2,param_2,param_3,param_4);
  }
  else {
    local_10 = FUN_140007640(param_1 << 2,uVar2,param_3,param_4);
  }
  return local_10;
}

