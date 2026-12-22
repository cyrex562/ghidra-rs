
void ptrmapPut(long *param_1,int param_2,char param_3,uint param_4,int *param_5)

{
  uint uVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (*param_5 != 0) goto LAB_00456530;
  if (param_2 == 0) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10416,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    *param_5 = 0xb;
    goto LAB_00456530;
  }
  iVar3 = 0;
  if (param_2 != 1) {
    iVar4 = (param_2 - 2U) - (param_2 - 2U) % (*(uint *)(param_1 + 7) / 5 + 1);
    iVar3 = iVar4 + 2;
    if (iVar3 == sqlite3PendingByte / *(uint *)((long)param_1 + 0x34) + 1) {
      iVar3 = iVar4 + 3;
    }
  }
  iVar4 = (**(code **)(*param_1 + 0x108))(*param_1,iVar3,&local_28,0);
  if (iVar4 != 0) {
    *param_5 = iVar4;
    goto LAB_00456530;
  }
  uVar5 = 0x10423;
  if (**(char **)(local_28 + 0x10) == '\0') {
    uVar1 = ((param_2 + -1) - iVar3) * 5;
    if ((int)uVar1 < 0) {
      uVar5 = 0x10428;
      goto LAB_00456594;
    }
    lVar2 = *(long *)(local_28 + 8);
    uVar6 = (ulong)uVar1;
    if ((*(char *)(lVar2 + uVar6) != param_3) ||
       (uVar1 = *(uint *)(lVar2 + 1 + uVar6),
       param_4 != (uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18))
       ) {
      iVar3 = sqlite3PagerWrite();
      *param_5 = iVar3;
      if (iVar3 == 0) {
        *(char *)(lVar2 + uVar6) = param_3;
        *(uint *)(lVar2 + 1 + uVar6) =
             param_4 >> 0x18 | (param_4 & 0xff0000) >> 8 | (param_4 & 0xff00) << 8 | param_4 << 0x18
        ;
      }
      goto LAB_00456521;
    }
  }
  else {
LAB_00456594:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar5,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    *param_5 = 0xb;
LAB_00456521:
    if (local_28 == 0) goto LAB_00456530;
  }
  sqlite3PagerUnrefNotNull();
LAB_00456530:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

