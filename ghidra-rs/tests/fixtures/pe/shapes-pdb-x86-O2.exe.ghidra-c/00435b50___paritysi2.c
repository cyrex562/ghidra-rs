
int __cdecl __paritysi2(int param_1)

{
  uint uVar1;
  
  uVar1 = (uint)param_1 >> 0x10 ^ param_1;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return (uint)((0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1) != 0);
}

