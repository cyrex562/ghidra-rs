
int __cdecl __parityti2(ulong128 *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = (ulonglong)*param_1 ^ *(ulonglong *)((longlong)param_1 + 8);
  uVar2 = uVar2 >> 0x20 ^ uVar2;
  uVar2 = uVar2 >> 0x10 ^ uVar2;
  uVar1 = (uint)(uVar2 >> 8) ^ (uint)uVar2;
  return (uint)((0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1) != 0);
}

