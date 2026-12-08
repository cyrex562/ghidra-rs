
undefined8 FUN_140001070(undefined8 param_1,float param_2)

{
  float local_res8;
  float fStackX_c;
  
  local_res8 = (float)param_1;
  fStackX_c = (float)((ulonglong)param_1 >> 0x20);
  return CONCAT44(fStackX_c * param_2,local_res8 * param_2);
}

