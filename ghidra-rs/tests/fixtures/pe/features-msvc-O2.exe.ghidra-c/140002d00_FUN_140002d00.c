
void FUN_140002d00(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_140001030();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_140002cf0();
  *puVar1 = *puVar1 | 2;
  return;
}

