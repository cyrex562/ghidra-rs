
void FUN_01014b74(void)

{
  long *plVar1;
  long lVar2;
  
  plVar1 = (long *)FUN_01014cd4();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    FUN_01014c0c(lVar2);
  }
  FUN_01014c0c(dummy_file);
  FUN_01014c0c(__stdout_used);
  FUN_01014c0c(dummy_file);
  return;
}

