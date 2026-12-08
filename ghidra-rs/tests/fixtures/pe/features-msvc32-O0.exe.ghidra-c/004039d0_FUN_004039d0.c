
void FUN_004039d0(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_00402c30();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_004039c0();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

