
undefined4 FUN_1400330e0(ulonglong *param_1,byte param_2)

{
  undefined4 uVar1;
  ulonglong uVar2;
  
  uVar2 = FUN_140033110(param_1,param_2);
  if (uVar2 == 0) {
    uVar1 = 0;
  }
  else {
    uVar1 = *(undefined4 *)((longlong)param_1 + 0xc);
  }
  return uVar1;
}

