
void FUN_140011a70(longlong param_1)

{
  code *pcVar1;
  
  RtlRestoreContext((PCONTEXT)(param_1 + 0xb0),(_EXCEPTION_RECORD *)0x0);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

