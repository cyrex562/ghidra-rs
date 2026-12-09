
void FUN_00404e70(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_00404520();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_00404e60();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

