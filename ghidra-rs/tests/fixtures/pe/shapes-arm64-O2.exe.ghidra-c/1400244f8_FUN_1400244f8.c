
uint FUN_1400244f8(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = (param_2 ^ param_1) >> 0x20 ^ param_2 ^ param_1;
  uVar2 = uVar2 >> 0x10 ^ uVar2;
  uVar1 = (uint)(uVar2 >> 8) ^ (uint)uVar2;
  return 0x6996U >> (ulonglong)((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

