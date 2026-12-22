
ulong vdbeSorterCompareText
                (long param_1,int *param_2,byte *param_3,undefined4 param_4,byte *param_5,
                undefined4 param_6)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  undefined8 uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ulong uVar8;
  long in_FS_OFFSET;
  uint local_48;
  uint local_44;
  long local_40;
  
  bVar1 = *param_3;
  bVar2 = *param_5;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_48 = (uint)param_3[1];
  if (0x7f < local_48) {
    sqlite3GetVarint32(param_3 + 1,&local_48);
  }
  uVar5 = local_48;
  local_44 = (uint)param_5[1];
  if (0x7f < local_44) {
    sqlite3GetVarint32(param_5 + 1,&local_44);
  }
  uVar6 = local_44;
  uVar7 = local_44;
  if ((int)uVar5 <= (int)local_44) {
    uVar7 = uVar5;
  }
  uVar7 = memcmp(param_3 + bVar1,param_5 + bVar2,
                 (long)((int)((uVar7 - 0xd) - ((int)(uVar7 - 0xd) >> 0x1f)) >> 1));
  lVar3 = *(long *)(*(long *)(param_1 + 0x10) + 0x28);
  if (uVar7 == 0) {
    uVar7 = uVar5 - uVar6;
    if (uVar7 != 0) goto LAB_0042a3f3;
    uVar8 = 0;
    if (1 < *(ushort *)(lVar3 + 6)) {
      uVar4 = *(undefined8 *)(param_1 + 0x18);
      if (*param_2 == 0) {
        sqlite3VdbeRecordUnpack(lVar3,param_6,param_5,uVar4);
        *param_2 = 1;
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        uVar8 = sqlite3VdbeRecordCompareWithSkip(param_4,param_3,uVar4,1);
        return uVar8;
      }
      goto LAB_0042a4ef;
    }
  }
  else {
LAB_0042a3f3:
    uVar8 = (ulong)uVar7;
    if (**(char **)(lVar3 + 0x18) != '\0') {
      uVar8 = (ulong)-uVar7;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar8;
  }
LAB_0042a4ef:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

