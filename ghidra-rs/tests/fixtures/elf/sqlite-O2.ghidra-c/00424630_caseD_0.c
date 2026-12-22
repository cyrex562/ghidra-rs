
undefined8 switchD_004243c8::caseD_0(long param_1)

{
  long *plVar1;
  long *plVar2;
  undefined4 uVar3;
  long *plVar4;
  long unaff_RBX;
  int in_R8D;
  undefined4 *unaff_R13;
  long in_FS_OFFSET;
  undefined8 in_stack_00000008;
  int iStack0000000000000010;
  long in_stack_00000028;
  
  iStack0000000000000010 = in_R8D;
  uVar3 = sqlite3LookasideUsed(param_1,in_stack_00000008);
  *unaff_R13 = uVar3;
  if (iStack0000000000000010 != 0) {
    plVar1 = *(long **)(param_1 + 0x1c0);
    if (plVar1 != (long *)0x0) {
      plVar2 = plVar1;
      do {
        plVar4 = plVar2;
        plVar2 = (long *)*plVar4;
      } while (plVar2 != (long *)0x0);
      *plVar4 = *(long *)(unaff_RBX + 0x1b8);
      *(long **)(unaff_RBX + 0x1b8) = plVar1;
      *(undefined8 *)(unaff_RBX + 0x1c0) = 0;
    }
    plVar1 = *(long **)(unaff_RBX + 0x1d0);
    if (plVar1 != (long *)0x0) {
      plVar2 = plVar1;
      do {
        plVar4 = plVar2;
        plVar2 = (long *)*plVar4;
      } while (plVar2 != (long *)0x0);
      *plVar4 = *(long *)(unaff_RBX + 0x1c8);
      *(long **)(unaff_RBX + 0x1c8) = plVar1;
      *(undefined8 *)(unaff_RBX + 0x1d0) = 0;
    }
  }
  if (in_stack_00000028 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

