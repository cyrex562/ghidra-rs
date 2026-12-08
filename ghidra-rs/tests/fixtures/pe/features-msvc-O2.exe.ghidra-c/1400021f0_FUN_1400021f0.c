
undefined8 FUN_1400021f0(undefined8 param_1,undefined8 param_2)

{
  float fVar1;
  
  fVar1 = (float)((ulonglong)param_2 >> 0x20);
  return CONCAT44(fVar1,fVar1 * (float)((ulonglong)param_1 >> 0x20) +
                        (float)param_2 * (float)param_1);
}

