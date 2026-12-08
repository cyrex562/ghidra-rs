
void FUN_00401930(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_00401180();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_00401920();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

