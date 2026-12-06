
float FUN_140001000(undefined8 param_1,undefined8 param_2)

{
  float local_18;
  float fStack_14;
  float local_10;
  float fStack_c;
  
  local_10 = (float)param_1;
  local_18 = (float)param_2;
  fStack_c = (float)((ulonglong)param_1 >> 0x20);
  fStack_14 = (float)((ulonglong)param_2 >> 0x20);
  return local_10 * local_18 + fStack_c * fStack_14;
}

