
int __cdecl __parityti2(ulong128 param_1)

{
  uint uVar1;
  
  uVar1 = (uint)param_1 ^ param_1._4_4_ ^ param_1._12_4_ ^ param_1._8_4_;
  uVar1 = uVar1 >> 0x10 ^ uVar1;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return (uint)((0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1) != 0);
}

