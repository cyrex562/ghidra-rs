
undefined4 float_to_int_clamped(undefined4 param_1,undefined4 param_2)

{
  undefined4 uVar1;
  
                    /* 0x1231  14  float_to_int_clamped */
  if ((double)CONCAT44(param_2,param_1) == 1000.0 || (double)CONCAT44(param_2,param_1) < 1000.0) {
    if (-1000.0 <= (double)CONCAT44(param_2,param_1)) {
      uVar1 = (undefined4)(longlong)(double)CONCAT44(param_2,param_1);
    }
    else {
      uVar1 = 0xfffffc18;
    }
  }
  else {
    uVar1 = 1000;
  }
  return uVar1;
}

