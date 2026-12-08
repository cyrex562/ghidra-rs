
undefined8 FUN_140002010(ulonglong param_1)

{
  undefined8 uVar1;
  
  if (param_1 == 0) {
    uVar1 = 0;
  }
  else if (param_1 < 0x1000) {
    uVar1 = FUN_1400040c0(param_1);
  }
  else {
    uVar1 = FUN_140002110(param_1);
  }
  return uVar1;
}

