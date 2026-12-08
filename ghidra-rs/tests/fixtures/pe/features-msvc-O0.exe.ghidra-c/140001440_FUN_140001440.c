
undefined4 FUN_140001440(double param_1,double param_2)

{
  undefined4 local_18;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_2) {
      if (param_1 == param_2) {
        local_18 = 0;
      }
      else {
        local_18 = 2;
      }
    }
    else {
      local_18 = 1;
    }
  }
  else {
    local_18 = 0xffffffff;
  }
  return local_18;
}

