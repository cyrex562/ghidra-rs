
ulong ptrmapGet(long *param_1,uint param_2,char *param_3,uint *param_4)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  undefined8 uVar5;
  int iVar6;
  long in_FS_OFFSET;
  long local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar6 = 0;
  if (1 < param_2) {
    iVar4 = (param_2 - 2) - (param_2 - 2) % (*(uint *)(param_1 + 7) / 5 + 1);
    iVar6 = iVar4 + 2;
    if (iVar6 == sqlite3PendingByte / *(uint *)((long)param_1 + 0x34) + 1) {
      iVar6 = iVar4 + 3;
    }
  }
  uVar3 = (**(code **)(*param_1 + 0x108))(*param_1,iVar6,&local_38,0);
  if ((int)uVar3 == 0) {
    uVar1 = ((param_2 - 1) - iVar6) * 5;
    if ((int)uVar1 < 0) {
      sqlite3PagerUnrefNotNull();
      uVar5 = 0x10455;
    }
    else {
      lVar2 = *(long *)(local_38 + 8);
      *param_3 = *(char *)(lVar2 + (ulong)uVar1);
      if (param_4 != (uint *)0x0) {
        uVar1 = *(uint *)(lVar2 + 1 + (ulong)uVar1);
        *param_4 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
      }
      sqlite3PagerUnrefNotNull();
      uVar3 = uVar3 & 0xffffffff;
      if ((byte)(*param_3 - 1U) < 5) goto LAB_004297e6;
      uVar5 = 0x1045d;
    }
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar5,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = 0xb;
  }
LAB_004297e6:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

