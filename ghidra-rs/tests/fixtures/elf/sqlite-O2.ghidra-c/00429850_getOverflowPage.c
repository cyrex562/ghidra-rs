
ulong getOverflowPage(long param_1,uint param_2,long *param_3,uint *param_4)

{
  uint uVar1;
  uint uVar2;
  ulong uVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  long in_FS_OFFSET;
  char local_2d;
  uint local_2c;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = 0;
  uVar1 = param_2;
  if (*(char *)(param_1 + 0x21) == '\0') {
LAB_004298e7:
    uVar3 = btreeGetPage(param_1,param_2,&local_28,(param_3 == (long *)0x0) * '\x02');
    if ((int)uVar3 == 0) {
      uVar1 = **(uint **)(local_28 + 0x50);
      *param_4 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
      if (param_3 == (long *)0x0) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_28 + 0x70));
      }
      else {
        *param_3 = local_28;
      }
    }
    else {
      *param_4 = 0;
      lVar5 = local_28;
      if (param_3 == (long *)0x0) {
        if (local_28 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(local_28 + 0x70));
          uVar3 = uVar3 & 0xffffffff;
        }
      }
      else {
LAB_00429916:
        *param_3 = lVar5;
      }
LAB_0042991a:
      if ((int)uVar3 != 0x65) goto LAB_00429921;
    }
  }
  else {
    do {
      uVar2 = uVar1 + 1;
      uVar6 = 0;
      if (1 < uVar2) {
        iVar4 = (uVar1 - 1) - (uVar1 - 1) % (*(uint *)(param_1 + 0x38) / 5 + 1);
        uVar6 = iVar4 + 2;
        if (uVar6 == sqlite3PendingByte / *(uint *)(param_1 + 0x34) + 1) {
          uVar6 = iVar4 + 3;
        }
      }
      uVar1 = uVar2;
    } while ((uVar2 == uVar6) || (sqlite3PendingByte / *(uint *)(param_1 + 0x34) + 1 == uVar2));
    if (*(uint *)(param_1 + 0x40) < uVar2) goto LAB_004298e7;
    uVar3 = ptrmapGet(param_1,uVar2,&local_2d,&local_2c);
    if ((int)uVar3 != 0) {
      *param_4 = 0;
      lVar5 = 0;
      if (param_3 != (long *)0x0) goto LAB_00429916;
      goto LAB_0042991a;
    }
    if ((local_2d != '\x04') || (local_2c != param_2)) goto LAB_004298e7;
    *param_4 = uVar2;
    if (param_3 != (long *)0x0) {
      *param_3 = 0;
    }
  }
  uVar3 = 0;
LAB_00429921:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

