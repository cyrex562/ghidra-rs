
void FUN_140029c20(longlong param_1)

{
  int iVar1;
  
  if (*(char *)(param_1 + 0xb) == '\0') {
    iVar1 = (**(code **)(**(longlong **)(param_1 + 0x50) + 0x28))(*(longlong **)(param_1 + 0x50),2);
    if (iVar1 != 0) {
      return;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140029c4c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(**(longlong **)(param_1 + 0x50) + 0x30))
            (*(longlong **)(param_1 + 0x50),param_1 + 0x68);
  return;
}

