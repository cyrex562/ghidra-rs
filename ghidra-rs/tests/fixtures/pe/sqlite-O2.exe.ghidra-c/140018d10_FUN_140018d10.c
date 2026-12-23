
undefined8 FUN_140018d10(longlong param_1,longlong param_2,undefined8 param_3)

{
  undefined8 uVar1;
  byte bVar2;
  byte bVar3;
  
  uVar1 = *(undefined8 *)(param_1 + 0x110);
  *(longlong *)(param_1 + 0x108) = param_2;
  *(undefined8 *)(param_1 + 0x110) = param_3;
  bVar2 = *(byte *)(param_1 + 0x6a) & 0xf;
  bVar3 = bVar2 + 0x80;
  if (param_2 == 0) {
    bVar3 = bVar2;
  }
  *(byte *)(param_1 + 0x6a) = bVar3;
  return uVar1;
}

