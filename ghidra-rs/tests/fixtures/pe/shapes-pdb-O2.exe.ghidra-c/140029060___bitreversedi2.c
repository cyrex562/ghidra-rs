
ulong64 __cdecl __bitreversedi2(ulong64 param_1)

{
  ulonglong uVar1;
  
  uVar1 = param_1 >> 0x38 | (param_1 & 0xff000000000000) >> 0x28 |
          (param_1 & 0xff0000000000) >> 0x18 | (param_1 & 0xff00000000) >> 8 |
          (param_1 & 0xff000000) << 8 | (param_1 & 0xff0000) << 0x18 | (param_1 & 0xff00) << 0x28 |
          param_1 << 0x38;
  uVar1 = (uVar1 & 0xf0f0f0f0f0f0f0f) << 4 | uVar1 >> 4 & 0xf0f0f0f0f0f0f0f;
  uVar1 = (uVar1 >> 2 & 0x3333333333333333) + (uVar1 & 0x3333333333333333) * 4;
  return (uVar1 >> 1 & 0x5555555555555555) + (uVar1 & 0x5555555555555555) * 2;
}

