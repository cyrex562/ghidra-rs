
undefined8 FUN_1400021c0(undefined8 param_1,undefined8 param_2)

{
  float fStackX_1c;
  float fStackX_24;
  
  fStackX_1c = (float)((ulonglong)param_2 >> 0x20);
  fStackX_24 = (float)((ulonglong)param_1 >> 0x20);
  return CONCAT44(fStackX_1c + fStackX_24,(float)param_2 + (float)param_1);
}

