
undefined4 float_to_int_clamped(undefined4 param_1,undefined4 param_2)

{
  double dVar1;
  undefined4 local_c;
  
  dVar1 = (double)CONCAT44(param_2,param_1);
  if (dVar1 <= 1000.0) {
    if (-1000.0 <= dVar1) {
      local_c = (undefined4)(longlong)dVar1;
    }
    else {
      local_c = 0xfffffc18;
    }
  }
  else {
    local_c = 1000;
  }
  return local_c;
}

