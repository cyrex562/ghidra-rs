
undefined8 vec2_dot(undefined8 param_1,undefined8 param_2)

{
  float fVar1;
  
  fVar1 = (float)((ulong)param_1 >> 0x20);
  return CONCAT44(fVar1,fVar1 * (float)((ulong)param_2 >> 0x20) + (float)param_1 * (float)param_2);
}

