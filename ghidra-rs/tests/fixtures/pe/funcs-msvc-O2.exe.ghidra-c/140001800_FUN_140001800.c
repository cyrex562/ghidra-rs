
void FUN_140001800(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_140001000();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_1400017f0();
  *puVar1 = *puVar1 | 2;
  return;
}

