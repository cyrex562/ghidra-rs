
short FUN_140010e10(short *param_1,short param_2)

{
  short sVar1;
  
  LOCK();
  sVar1 = *param_1;
  *param_1 = *param_1 + param_2;
  UNLOCK();
  return sVar1;
}

