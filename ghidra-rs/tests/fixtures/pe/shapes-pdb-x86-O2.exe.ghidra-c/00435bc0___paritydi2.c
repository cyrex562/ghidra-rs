
int __cdecl __paritydi2(long64 param_1)

{
  uint uVar1;
  
  uVar1 = ((uint)param_1 ^ param_1._4_4_) >> 0x10 ^ (uint)param_1 ^ param_1._4_4_;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return (uint)((0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1) != 0);
}

