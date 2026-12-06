
undefined8 vec2_add(undefined8 param_1,undefined8 param_2)

{
  float local_20;
  float fStack_1c;
  
  local_20 = (float)param_1;
  fStack_1c = (float)((ulong)param_1 >> 0x20);
  return CONCAT44((float)((ulong)param_2 >> 0x20) + fStack_1c,(float)param_2 + local_20);
}

