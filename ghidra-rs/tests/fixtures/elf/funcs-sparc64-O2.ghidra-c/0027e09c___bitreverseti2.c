
/* WARNING: Removing unreachable block (ram,0x0027e09c) */
/* WARNING: Removing unreachable block (ram,0x0027e200) */

ulonglong __bitreverseti2(undefined8 param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  uVar1 = param_2 << 0x38 | (param_2 & 0xff00) << 0x28 |
          (param_2 & 0xff0000) << 0x18 | (param_2 & 0xff000000) << 8 |
          param_2 >> 8 & 0xff000000 | param_2 >> 0x18 & 0xff0000 |
          param_2 >> 0x28 & 0xff00 | param_2 >> 0x38;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f0f0f0f0f | (uVar1 & 0xf0f0f0f0f0f0f0f) << 4;
  uVar1 = uVar1 >> 2 & 0x3333333333333333 | (uVar1 & 0x3333333333333333) << 2;
  return uVar1 >> 1 & 0x5555555555555555 | (uVar1 & 0x5555555555555555) << 1;
}

