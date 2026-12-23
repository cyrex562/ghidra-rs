
long64 __cdecl __ashrdi3(long64 param_1,int param_2)

{
  byte bVar1;
  
  bVar1 = (byte)param_2;
  if (0x1f < param_2) {
    return CONCAT44(param_1._4_4_ >> 0x1f,param_1._4_4_ >> (bVar1 & 0x1f));
  }
  if (param_2 == 0) {
    return param_1;
  }
  return CONCAT44(param_1._4_4_ >> (bVar1 & 0x1f),
                  param_1._4_4_ << (-bVar1 & 0x1f) | (uint)param_1 >> (bVar1 & 0x1f));
}

