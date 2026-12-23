
void FUN_01014f94(void)

{
  long unaff_r2;
  long *plVar1;
  long lVar2;
  
  plVar1 = (long *)FUN_010150f4();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_0101502c(lVar2);
  }
  FUN_0101502c(*(undefined8 *)(unaff_r2 + 0x8900));
  FUN_0101502c(*(undefined8 *)(unaff_r2 + 0x82d0));
  FUN_0101502c(*(undefined8 *)(unaff_r2 + 0x8900));
  return;
}

