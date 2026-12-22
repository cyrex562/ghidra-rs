
long FUN_01017c08(long param_1)

{
  int iVar1;
  byte in_cr0;
  
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    param_1 = -param_1;
  }
  iVar1 = FUN_01013e78(param_1);
  return (long)iVar1;
}

