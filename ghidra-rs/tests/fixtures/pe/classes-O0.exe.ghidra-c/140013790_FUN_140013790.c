
undefined4 FUN_140013790(short *param_1,int param_2)

{
  short sVar1;
  
  LOCK();
  sVar1 = *param_1;
  *param_1 = *param_1 + (short)-param_2;
  UNLOCK();
  return CONCAT22((short)((uint)-param_2 >> 0x10),sVar1);
}

