
undefined4 FUN_00401cd4(uint *param_1)

{
  uint *puVar1;
  undefined4 uVar2;
  bool bVar3;
  
  puVar1 = (uint *)*param_1;
  bVar3 = (*puVar1 & 0x20ffffff) == 0x20474343;
  if (bVar3) {
    puVar1 = (uint *)(uint)(byte)puVar1[1];
  }
  if (bVar3 && ((uint)puVar1 & 1) == 0) {
    uVar2 = 0xffffffff;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}

