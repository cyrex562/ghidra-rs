
void FUN_004018b0(void)

{
  uint *puVar1;
  
  puVar1 = (uint *)FUN_00401000();
  *puVar1 = *puVar1 | 0x24;
  puVar1[1] = puVar1[1];
  puVar1 = (uint *)FUN_004018a0();
  *puVar1 = *puVar1 | 2;
  puVar1[1] = puVar1[1];
  return;
}

