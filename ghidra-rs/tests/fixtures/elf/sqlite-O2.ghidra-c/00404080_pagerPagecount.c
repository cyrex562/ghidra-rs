
undefined8 pagerPagecount(long param_1,uint *param_2)

{
  uint uVar1;
  long lVar2;
  undefined8 uVar3;
  long *plVar4;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  lVar2 = *(long *)(param_1 + 0x120);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if ((lVar2 == 0) || (*(short *)(lVar2 + 0x3c) < 0)) {
    plVar4 = *(long **)(param_1 + 0x48);
    lVar2 = *plVar4;
    if (lVar2 != 0) goto LAB_004040b9;
LAB_00404130:
    uVar1 = 0;
  }
  else {
    uVar1 = *(uint *)(lVar2 + 0x5c);
    if (uVar1 == 0) {
      plVar4 = *(long **)(param_1 + 0x48);
      lVar2 = *plVar4;
      if (lVar2 == 0) goto LAB_00404130;
LAB_004040b9:
      local_28 = 0;
      uVar3 = (**(code **)(lVar2 + 0x30))(plVar4,&local_28);
      if ((int)uVar3 != 0) goto LAB_004040f3;
      uVar1 = (uint)((local_28 + -1 + *(long *)(param_1 + 0xc0)) / *(long *)(param_1 + 0xc0));
    }
    if (*(uint *)(param_1 + 0xbc) < uVar1) {
      *(uint *)(param_1 + 0xbc) = uVar1;
    }
  }
  *param_2 = uVar1;
  uVar3 = 0;
LAB_004040f3:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

