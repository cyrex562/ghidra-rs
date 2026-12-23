
undefined8 sqlite3_profile(long param_1,long param_2,undefined8 param_3)

{
  byte bVar1;
  undefined8 uVar2;
  
  uVar2 = *(undefined8 *)(param_1 + 0x108);
  *(long *)(param_1 + 0x100) = param_2;
  *(undefined8 *)(param_1 + 0x108) = param_3;
  bVar1 = *(byte *)(param_1 + 0x6a) & 0xf;
  if (param_2 != 0) {
    bVar1 = *(byte *)(param_1 + 0x6a) & 0xf | 0x80;
  }
  *(byte *)(param_1 + 0x6a) = bVar1;
  return uVar2;
}

