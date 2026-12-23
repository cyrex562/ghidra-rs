
uint FUN_140047250(longlong param_1,uint param_2)

{
  uint uVar1;
  uint *puVar2;
  
  puVar2 = *(uint **)(param_1 + 0x60);
  if (puVar2 == (uint *)0x0) {
    uVar1 = *(uint *)(param_1 + 0x40);
    puVar2 = (uint *)FUN_140002c10(0x200);
    if (puVar2 == (uint *)0x0) {
      *(undefined8 *)(param_1 + 0x60) = 0;
      return 7;
    }
    FUN_1400d1de0((undefined1 (*) [16])(puVar2 + 1),0,0x1fc);
    *puVar2 = uVar1;
    *(uint **)(param_1 + 0x60) = puVar2;
  }
  else {
    uVar1 = *puVar2;
  }
  if (uVar1 < param_2) {
    return 0;
  }
  uVar1 = FUN_140023c70(puVar2,param_2);
  return uVar1;
}

