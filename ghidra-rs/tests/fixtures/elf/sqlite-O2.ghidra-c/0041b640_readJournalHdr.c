
undefined8 readJournalHdr(long param_1,int param_2,long param_3,uint *param_4,uint *param_5)

{
  long *plVar1;
  undefined8 uVar2;
  ulong uVar3;
  long lVar4;
  uint uVar5;
  long lVar6;
  long in_FS_OFFSET;
  uint local_40;
  uint local_3c;
  long local_38;
  long local_30;
  
  uVar3 = (ulong)*(uint *)(param_1 + 0xb8);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar6 = 0;
  if (*(long *)(param_1 + 0x60) != 0) {
    lVar6 = ((*(long *)(param_1 + 0x60) + -1) / (long)uVar3 + 1) * uVar3;
    uVar3 = uVar3 + lVar6;
  }
  *(long *)(param_1 + 0x60) = lVar6;
  if (param_3 < (long)uVar3) {
LAB_0041b7a0:
    uVar2 = 0x65;
  }
  else {
    if ((param_2 != 0) || (*(long *)(param_1 + 0x68) != lVar6)) {
      uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                        (*(long **)(param_1 + 0x50),&local_38,8,lVar6);
      if ((int)uVar2 != 0) goto LAB_0041b760;
      if (local_38 != -0x289c5edf06fa2a27) goto LAB_0041b7a0;
    }
    uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                      (*(long **)(param_1 + 0x50),&local_3c,4,lVar6 + 8);
    if ((int)uVar2 != 0) goto LAB_0041b760;
    plVar1 = *(long **)(param_1 + 0x50);
    *param_4 = local_3c >> 0x18 | (local_3c & 0xff0000) >> 8 | (local_3c & 0xff00) << 8 |
               local_3c << 0x18;
    uVar2 = (**(code **)(*plVar1 + 0x10))(plVar1,&local_3c,4,lVar6 + 0xc);
    if ((int)uVar2 != 0) goto LAB_0041b760;
    *(uint *)(param_1 + 0x38) =
         local_3c >> 0x18 | (local_3c & 0xff0000) >> 8 | (local_3c & 0xff00) << 8 | local_3c << 0x18
    ;
    uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                      (*(long **)(param_1 + 0x50),&local_3c,4,lVar6 + 0x10);
    if ((int)uVar2 != 0) goto LAB_0041b760;
    lVar4 = *(long *)(param_1 + 0x60);
    *param_5 = local_3c >> 0x18 | (local_3c & 0xff0000) >> 8 | (local_3c & 0xff00) << 8 |
               local_3c << 0x18;
    if (lVar4 == 0) {
      uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                        (*(long **)(param_1 + 0x50),&local_3c,4,lVar6 + 0x14);
      uVar5 = local_3c;
      if (((int)uVar2 != 0) ||
         (uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                            (*(long **)(param_1 + 0x50),&local_3c,4,lVar6 + 0x18), (int)uVar2 != 0))
      goto LAB_0041b760;
      uVar5 = uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 | uVar5 << 0x18;
      local_40 = local_3c >> 0x18 | (local_3c & 0xff0000) >> 8 | (local_3c & 0xff00) << 8 |
                 local_3c << 0x18;
      if (local_3c == 0) {
        local_40 = (uint)*(undefined8 *)(param_1 + 0xc0);
      }
      if ((0xfe00 < local_40 - 0x200) || (0xffe0 < uVar5 - 0x20)) goto LAB_0041b7a0;
      uVar2 = 0x65;
      if ((local_40 - 1 & local_40) != 0 || (uVar5 - 1 & uVar5) != 0) goto LAB_0041b760;
      uVar2 = sqlite3PagerSetPagesize(param_1,&local_40,0xffffffff);
      *(uint *)(param_1 + 0xb8) = uVar5;
      lVar4 = *(long *)(param_1 + 0x60);
    }
    *(ulong *)(param_1 + 0x60) = (ulong)*(uint *)(param_1 + 0xb8) + lVar4;
  }
LAB_0041b760:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

