
undefined8 vec2_scale(undefined8 param_1,float param_2)

{
  float local_20;
  float fStack_1c;
  
  local_20 = (float)param_1;
  fStack_1c = (float)((ulong)param_1 >> 0x20);
  return CONCAT44(fStack_1c * param_2,local_20 * param_2);
}

