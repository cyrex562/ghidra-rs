
undefined8 FUN_140001030(undefined8 param_1,undefined8 param_2)

{
  float local_res8;
  float fStackX_c;
  float local_res10;
  float fStackX_14;
  
  local_res8 = (float)param_1;
  local_res10 = (float)param_2;
  fStackX_c = (float)((ulonglong)param_1 >> 0x20);
  fStackX_14 = (float)((ulonglong)param_2 >> 0x20);
  return CONCAT44(fStackX_c + fStackX_14,local_res8 + local_res10);
}

