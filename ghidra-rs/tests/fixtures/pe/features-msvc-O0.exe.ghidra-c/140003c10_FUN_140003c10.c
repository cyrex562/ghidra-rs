
void FUN_140003c10(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_140003200();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_140003c00();
  *puVar1 = *puVar1 | 2;
  return;
}

