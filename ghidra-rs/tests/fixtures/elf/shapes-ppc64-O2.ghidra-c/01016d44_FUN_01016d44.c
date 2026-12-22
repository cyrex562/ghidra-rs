
undefined8 FUN_01016d44(long param_1,long param_2,undefined8 param_3)

{
  long lVar1;
  undefined8 uVar2;
  byte in_cr0;
  undefined8 local_10;
  
                    /* Unresolved local var: long r6@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[DW_OP_reg5(r5)]
                       Unresolved local var: long r7@[DW_OP_reg7(r7)]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    param_1 = -param_1;
  }
  lVar1 = FUN_01013e78(param_1,param_2 >> 0x20,param_2,&local_10,param_3);
  uVar2 = 0xffffffffffffffff;
  if (lVar1 == 0) {
    uVar2 = local_10;
  }
  return uVar2;
}

