
bool FUN_140029a80(ulonglong *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = (*param_1 ^ param_1[1]) >> 0x20 ^ *param_1 ^ param_1[1];
  uVar2 = uVar2 >> 0x10 ^ uVar2;
  uVar1 = (uint)(uVar2 >> 8) ^ (uint)uVar2;
  return (0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1) != 0;
}

