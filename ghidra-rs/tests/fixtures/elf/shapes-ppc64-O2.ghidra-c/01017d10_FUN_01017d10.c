
long FUN_01017d10(long param_1,undefined8 param_2)

{
  int iVar1;
  byte in_cr0;
  
  dummy();
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    param_1 = -param_1;
  }
  iVar1 = FUN_01013e78(param_1,param_2);
  return (long)iVar1;
}

