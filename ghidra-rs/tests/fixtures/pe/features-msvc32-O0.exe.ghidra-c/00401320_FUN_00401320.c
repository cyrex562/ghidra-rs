
undefined4 __cdecl FUN_00401320(double param_1,double param_2)

{
  undefined4 local_8;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_2) {
      if (param_1 == param_2) {
        local_8 = 0;
      }
      else {
        local_8 = 2;
      }
    }
    else {
      local_8 = 1;
    }
  }
  else {
    local_8 = 0xffffffff;
  }
  return local_8;
}

