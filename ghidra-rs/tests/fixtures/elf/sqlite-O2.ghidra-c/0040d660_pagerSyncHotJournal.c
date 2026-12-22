
void pagerSyncHotJournal(long param_1)

{
  int iVar1;
  
  if (*(char *)(param_1 + 0xb) == '\0') {
    iVar1 = (**(code **)(**(long **)(param_1 + 0x50) + 0x28))(*(long **)(param_1 + 0x50),2);
    if (iVar1 != 0) {
      return;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x0040d680. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(**(long **)(param_1 + 0x50) + 0x30))(*(long **)(param_1 + 0x50),param_1 + 0x68);
  return;
}

