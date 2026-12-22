
void FUN_01016614(void)

{
  long unaff_r2;
  long *plVar1;
  long lVar2;
  
  plVar1 = (long *)FUN_01016774();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_010166ac(lVar2);
  }
  FUN_010166ac(*(undefined8 *)(unaff_r2 + 0x8b58));
  FUN_010166ac(*(undefined8 *)(unaff_r2 + 0x8508));
  FUN_010166ac(*(undefined8 *)(unaff_r2 + 0x8b58));
  return;
}

