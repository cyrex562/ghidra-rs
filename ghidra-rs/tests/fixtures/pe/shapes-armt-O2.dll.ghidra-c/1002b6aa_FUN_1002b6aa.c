
uint FUN_1002b6aa(uint param_1)

{
  uint uVar1;
  
  uVar1 = param_1 ^ param_1 >> 0x10;
  uVar1 = uVar1 ^ uVar1 >> 8;
  return 0x6996U >> ((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

