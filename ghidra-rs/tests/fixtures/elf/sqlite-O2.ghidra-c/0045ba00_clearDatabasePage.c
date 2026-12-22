
ulong clearDatabasePage(long param_1,undefined8 param_2,int param_3,long *param_4)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  ulong uVar4;
  uint *puVar5;
  long lVar6;
  long in_FS_OFFSET;
  long local_60;
  undefined1 local_58 [16];
  uint local_48;
  ushort local_44;
  undefined2 local_42;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(uint *)(param_1 + 0x40) < (uint)param_2) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1258b,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar4 = 0xb;
    goto LAB_0045bb11;
  }
  uVar4 = getAndInitPage(param_1,param_2,&local_60,0,0);
  if ((int)uVar4 != 0) goto LAB_0045bb11;
  if (((*(byte *)(param_1 + 0x20) & 4) == 0) && (*(short *)(*(long *)(local_60 + 0x70) + 0x36) != 1)
     ) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12592,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = 0xb;
  }
  else {
    bVar1 = *(byte *)(local_60 + 9);
    lVar6 = 0;
    if (*(short *)(local_60 + 0x18) != 0) {
      do {
        uVar2 = *(ushort *)(*(long *)(local_60 + 0x60) + lVar6 * 2);
        puVar5 = (uint *)((ulong)((uVar2 << 8 | uVar2 >> 8) & *(ushort *)(local_60 + 0x1a)) +
                         *(long *)(local_60 + 0x50));
        if (*(char *)(local_60 + 8) == '\0') {
          uVar3 = *puVar5;
          uVar3 = clearDatabasePage(param_1,uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 |
                                            (uVar3 & 0xff00) << 8 | uVar3 << 0x18,1,param_4);
          if (uVar3 != 0) goto LAB_0045bb00;
        }
        (**(code **)(local_60 + 0x80))(local_60,puVar5,local_58);
        if ((local_44 != local_48) &&
           (uVar3 = clearCellOverflow_isra_0
                              (*(undefined8 *)(local_60 + 0x48),*(undefined8 *)(local_60 + 0x58),
                               puVar5,local_48,(uint)local_44,local_42), uVar3 != 0))
        goto LAB_0045bb00;
        lVar6 = lVar6 + 1;
      } while ((int)lVar6 < (int)(uint)*(ushort *)(local_60 + 0x18));
    }
    if (*(char *)(local_60 + 8) == '\0') {
      uVar3 = *(uint *)(*(long *)(local_60 + 0x50) + 8 + (ulong)bVar1);
      uVar3 = clearDatabasePage(param_1,uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 |
                                        (uVar3 & 0xff00) << 8 | uVar3 << 0x18,1,param_4);
      if (uVar3 != 0) goto LAB_0045bb00;
      if (*(char *)(local_60 + 1) == '\0') goto LAB_0045bbb7;
    }
    else {
LAB_0045bbb7:
      if (param_4 != (long *)0x0) {
        *param_4 = *param_4 + (ulong)*(ushort *)(local_60 + 0x18);
      }
    }
    if (param_3 == 0) {
      uVar3 = sqlite3PagerWrite(*(undefined8 *)(local_60 + 0x70));
      if (uVar3 == 0) {
        zeroPage(local_60,*(byte *)(*(long *)(local_60 + 0x50) + (ulong)bVar1) | 8);
      }
    }
    else {
      uVar3 = freePage2(*(undefined8 *)(local_60 + 0x48),local_60,*(undefined4 *)(local_60 + 4));
    }
  }
LAB_0045bb00:
  sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
  uVar4 = (ulong)uVar3;
LAB_0045bb11:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

