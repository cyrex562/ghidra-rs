
double __cdecl __floatsidf(int param_1)

{
  uint uVar1;
  uint uVar2;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar2 = -param_1;
  if (-param_1 < 0) {
    uVar2 = param_1;
  }
  uVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  return (double)(((ulonglong)uVar1 << 0x34) + 0x3ff0000000000000 +
                  ((ulonglong)uVar2 << (0x34U - (char)uVar1 & 0x3f) ^ 0x10000000000000) |
                 (ulonglong)(param_1 < 0) << 0x3f);
}

