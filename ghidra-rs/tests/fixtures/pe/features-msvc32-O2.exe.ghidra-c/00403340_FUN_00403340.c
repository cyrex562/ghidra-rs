
void FUN_00403340(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_00401040();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_00403330();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

