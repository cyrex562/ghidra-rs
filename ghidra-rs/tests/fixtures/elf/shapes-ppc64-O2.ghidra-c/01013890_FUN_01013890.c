
undefined8 FUN_01013890(long param_1)

{
  long unaff_r2;
  int iVar2;
  undefined8 uVar1;
  byte in_xer_so;
  
  *(long *)param_1 = param_1;
  iVar2 = __set_thread_area(param_1 + 0x70c8);
  if (iVar2 < 0) {
    uVar1 = 0xffffffffffffffff;
  }
  else {
    if (iVar2 < 1) {
      *(undefined1 *)(unaff_r2 + 0x86e0) = 1;
    }
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
    *(undefined4 *)(param_1 + 0x28) = 2;
    iVar2 = (int)unaff_r2 + 0x8538;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar2 = -iVar2;
    }
    *(int *)(param_1 + 0x20) = iVar2;
    *(long *)(param_1 + 0x98) = unaff_r2 + 0x8718;
    *(long *)(param_1 + 0x78) = param_1 + 0x78;
    uVar1 = *(undefined8 *)(unaff_r2 + 0x86c8);
    *(long *)(param_1 + 8) = param_1;
    *(long *)(param_1 + 0x10) = param_1;
    *(undefined8 *)(param_1 + 0x18) = uVar1;
    uVar1 = 0;
  }
  return uVar1;
}

