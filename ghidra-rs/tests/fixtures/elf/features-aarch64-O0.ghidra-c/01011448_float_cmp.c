
undefined4 float_cmp(double param_1,double param_2)

{
  undefined4 local_4;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_2) {
      local_4 = 0;
      if (param_1 != param_2) {
        local_4 = 2;
      }
    }
    else {
      local_4 = 1;
    }
  }
  else {
    local_4 = 0xffffffff;
  }
  return local_4;
}

