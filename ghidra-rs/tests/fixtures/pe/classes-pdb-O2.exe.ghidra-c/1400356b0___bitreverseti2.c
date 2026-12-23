
ulong128 * __cdecl __bitreverseti2(ulong128 *__return_storage_ptr__,ulong128 *param_1)

{
  ulonglong uVar1;
  
  uVar1 = (ulonglong)*__return_storage_ptr__;
  uVar1 = uVar1 >> 0x38 | (uVar1 & 0xff000000000000) >> 0x28 | (uVar1 & 0xff0000000000) >> 0x18 |
          (uVar1 & 0xff00000000) >> 8 | (uVar1 & 0xff000000) << 8 | (uVar1 & 0xff0000) << 0x18 |
          (uVar1 & 0xff00) << 0x28 | uVar1 << 0x38;
  uVar1 = (uVar1 & 0xf0f0f0f0f0f0f0f) << 4 | uVar1 >> 4 & 0xf0f0f0f0f0f0f0f;
  uVar1 = (uVar1 >> 2 & 0x3333333333333333) + (uVar1 & 0x3333333333333333) * 4;
  return (ulong128 *)((uVar1 >> 1 & 0x5555555555555555) + (uVar1 & 0x5555555555555555) * 2);
}

