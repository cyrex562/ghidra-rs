
uint FUN_1800242bc(uint param_1)

{
  uint uVar1;
  
  uVar1 = param_1 ^ param_1 >> 0x10;
  uVar1 = uVar1 ^ uVar1 >> 8;
  return 0x6996U >> (ulonglong)((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

