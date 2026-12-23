
int __parityti2(ulong128 param_1)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = SUB168((undefined1  [16])param_1 >> 0x40,0) ^ (ulonglong)param_1;
  uVar2 = uVar2 >> 0x20 ^ uVar2;
  uVar2 = uVar2 >> 0x10 ^ uVar2;
  uVar1 = (uint)(uVar2 >> 8) ^ (uint)uVar2;
  return 0x6996U >> (ulonglong)((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

