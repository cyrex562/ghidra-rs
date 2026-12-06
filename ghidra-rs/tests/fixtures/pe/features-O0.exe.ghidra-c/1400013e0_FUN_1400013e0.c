
undefined4 FUN_1400013e0(double param_1,double param_2)

{
  undefined4 local_c;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_2) {
      local_c = 2;
      if (param_1 == param_2) {
        local_c = 0;
      }
    }
    else {
      local_c = 1;
    }
  }
  else {
    local_c = 0xffffffff;
  }
  return local_c;
}

