
int __cdecl __popcountdi2(long64 param_1)

{
  ulonglong uVar1;
  
  uVar1 = param_1 - ((ulonglong)param_1 >> 1 & 0x5555555555555555);
  uVar1 = (uVar1 >> 2 & 0x3333333333333333) + (uVar1 & 0x3333333333333333);
  return (int)(byte)(((uVar1 >> 4) + uVar1 & 0xf0f0f0f0f0f0f0f) * 0x101010101010101 >> 0x38);
}

