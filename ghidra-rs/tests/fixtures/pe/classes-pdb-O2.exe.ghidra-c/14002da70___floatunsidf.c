
double __cdecl __floatunsidf(uint param_1)

{
  uint uVar1;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar1 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  return (double)(((ulonglong)uVar1 << 0x34) + 0x3ff0000000000000 +
                 ((ulonglong)param_1 << (0x34U - (char)uVar1 & 0x3f) ^ 0x10000000000000));
}

