
undefined8 sqlite3_profile(long param_1,long param_2,undefined8 param_3)

{
  undefined8 uVar1;
  byte bVar2;
  
  uVar1 = *(undefined8 *)(param_1 + 0x108);
  *(long *)(param_1 + 0x100) = param_2;
  *(undefined8 *)(param_1 + 0x108) = param_3;
  bVar2 = *(byte *)(param_1 + 0x6a) & 0xf;
  if (param_2 != 0) {
    bVar2 = bVar2 | 0x80;
  }
  *(byte *)(param_1 + 0x6a) = bVar2;
  return uVar1;
}

