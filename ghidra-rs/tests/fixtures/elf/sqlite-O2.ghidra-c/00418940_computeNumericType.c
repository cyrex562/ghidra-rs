
undefined8 computeNumericType(undefined8 *param_1)

{
  undefined1 uVar1;
  undefined4 uVar2;
  int iVar3;
  undefined8 uVar4;
  long in_FS_OFFSET;
  undefined8 local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (((*(byte *)((long)param_1 + 9) & 0x40) == 0) ||
     (iVar3 = sqlite3VdbeMemExpandBlob(param_1), iVar3 == 0)) {
    uVar1 = *(undefined1 *)((long)param_1 + 10);
    uVar2 = *(undefined4 *)((long)param_1 + 0xc);
    uVar4 = param_1[2];
    iVar3 = sqlite3AtoF(uVar4,param_1,uVar2,uVar1);
    if (iVar3 < 1) {
      if ((iVar3 == 0) && (iVar3 = sqlite3Atoi64(uVar4,&local_38,uVar2,uVar1), iVar3 < 2))
      goto LAB_004189d0;
    }
    else if ((iVar3 == 1) && (iVar3 = sqlite3Atoi64(uVar4,&local_38,uVar2,uVar1), iVar3 == 0)) {
LAB_004189d0:
      *param_1 = local_38;
      goto LAB_004189e7;
    }
    uVar4 = 8;
  }
  else {
    *param_1 = 0;
LAB_004189e7:
    uVar4 = 4;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

