
undefined8 float_cmp(double param_1,double param_2)

{
  undefined8 uVar1;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_2) {
      if (param_1 == param_2) {
        uVar1 = 0;
      }
      else {
        uVar1 = 2;
      }
    }
    else {
      uVar1 = 1;
    }
  }
  else {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

