
undefined8 FUN_140001040(undefined8 param_1,undefined8 param_2)

{
  float local_20;
  float fStack_1c;
  float local_18;
  float fStack_14;
  
  local_18 = (float)param_1;
  local_20 = (float)param_2;
  fStack_14 = (float)((ulonglong)param_1 >> 0x20);
  fStack_1c = (float)((ulonglong)param_2 >> 0x20);
  return CONCAT44(fStack_14 + fStack_1c,local_18 + local_20);
}

