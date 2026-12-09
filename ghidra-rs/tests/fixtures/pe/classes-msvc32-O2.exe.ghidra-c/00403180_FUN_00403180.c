
void FUN_00403180(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_004021f0();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_00403170();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

