
ulong128 * __cdecl __bswapti2(ulong128 *__return_storage_ptr__,ulong128 *param_1)

{
  ulonglong uVar1;
  
  uVar1 = (ulonglong)*__return_storage_ptr__;
  return (ulong128 *)
         (uVar1 >> 0x38 | (uVar1 & 0xff000000000000) >> 0x28 | (uVar1 & 0xff0000000000) >> 0x18 |
          (uVar1 & 0xff00000000) >> 8 | (uVar1 & 0xff000000) << 8 | (uVar1 & 0xff0000) << 0x18 |
          (uVar1 & 0xff00) << 0x28 | uVar1 << 0x38);
}

