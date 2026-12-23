
uint FUN_1002b6d0(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  
  uVar1 = param_1 ^ param_2 ^ param_4 ^ param_3;
  uVar1 = uVar1 ^ uVar1 >> 0x10;
  uVar1 = uVar1 ^ uVar1 >> 8;
  return 0x6996U >> ((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

