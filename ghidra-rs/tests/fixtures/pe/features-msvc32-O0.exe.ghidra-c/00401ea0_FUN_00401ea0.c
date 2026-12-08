
undefined * __cdecl FUN_00401ea0(int param_1)

{
  undefined *local_8;
  
  if ((param_1 < 1) || (0xc < param_1)) {
    local_8 = &DAT_00405060;
  }
  else {
    local_8 = *(undefined **)(&DAT_0040411c + param_1 * 4);
  }
  return local_8;
}

