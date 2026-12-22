
long FUN_01017ddc(ulong param_1,ulong param_2,long param_3)

{
  ulong uVar1;
  byte in_cr0;
  
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r3@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    param_1 = -param_1;
  }
  if ((long)param_1 < 0) {
    uVar1 = param_1;
  }
  else {
    uVar1 = 0;
    if (param_1 < param_2) {
      fastMemset((____u8)(param_3 + param_1),0,param_2 - param_1);
    }
  }
  return (long)(int)uVar1;
}

