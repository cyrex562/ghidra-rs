
undefined4 dispatch(uint param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  
  if (param_1 < 3) {
    uVar1 = (**(code **)(param_1 * 4 + 0x107ad))(param_2,param_3);
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}

