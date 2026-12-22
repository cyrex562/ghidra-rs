
uint sqlite3FkOldmask_part_0(undefined8 param_1,undefined8 *param_2)

{
  short *psVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  short *psVar5;
  short *psVar6;
  uint uVar7;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  uVar7 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  for (lVar4 = param_2[9]; lVar4 != 0; lVar4 = *(long *)(lVar4 + 8)) {
    if (0 < *(int *)(lVar4 + 0x28)) {
      lVar3 = lVar4;
      do {
        uVar7 = uVar7 | 1 << (*(uint *)(lVar3 + 0x40) & 0x1f);
        if (0x1f < (int)*(uint *)(lVar3 + 0x40)) {
          uVar7 = 0xffffffff;
        }
        lVar3 = lVar3 + 0x10;
      } while (lVar3 != (long)*(int *)(lVar4 + 0x28) * 0x10 + lVar4);
    }
  }
  lVar4 = findElementWithHash(param_2[0xc] + 0x50,*param_2,0);
  for (lVar4 = *(long *)(lVar4 + 0x10); lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x18)) {
    while( true ) {
      local_48 = 0;
      sqlite3FkLocateIndex_constprop_0(param_1,param_2,lVar4,&local_48,0);
      if ((local_48 != 0) && (*(ushort *)(local_48 + 0x5e) != 0)) break;
      lVar4 = *(long *)(lVar4 + 0x18);
      if (lVar4 == 0) goto LAB_004368b1;
    }
    psVar1 = *(short **)(local_48 + 8) + 1;
    psVar5 = *(short **)(local_48 + 8);
    psVar6 = psVar1;
    while( true ) {
      uVar2 = 1 << ((byte)*psVar5 & 0x1f) | uVar7;
      uVar7 = 0xffffffff;
      if (*psVar5 < 0x20) {
        uVar7 = uVar2;
      }
      if (psVar1 + (*(ushort *)(local_48 + 0x5e) - 1) == psVar6) break;
      psVar5 = psVar6;
      psVar6 = psVar6 + 1;
    }
  }
LAB_004368b1:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7;
}

