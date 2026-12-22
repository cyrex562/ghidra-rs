
int getDigits(byte *param_1,byte *param_2,undefined8 param_3,undefined8 param_4,undefined8 param_5,
             undefined8 param_6,undefined8 param_7)

{
  byte bVar1;
  long lVar2;
  ulong uVar3;
  undefined8 *puVar4;
  int iVar5;
  byte *pbVar6;
  byte *pbVar7;
  int iVar8;
  long in_FS_OFFSET;
  uint local_58;
  undefined8 *local_50;
  undefined8 local_38 [4];
  undefined8 local_18;
  undefined8 local_10;
  
  iVar8 = 0;
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  local_50 = &param_7;
  local_58 = 0x10;
  while( true ) {
    if (*param_2 == 0x30) {
      iVar5 = 0;
    }
    else {
      iVar5 = 0;
      pbVar6 = param_1 + (*param_2 - 0x30 & 0xff);
      pbVar7 = param_1;
      do {
        bVar1 = *pbVar7;
        if ((sqlite3CtypeMap[bVar1] & 4) == 0) goto LAB_0040629d;
        pbVar7 = pbVar7 + 1;
        iVar5 = (char)bVar1 + -0x30 + iVar5 * 10;
        param_1 = pbVar6;
      } while (pbVar7 != pbVar6);
    }
    if (((int)(uint)*(ushort *)(aMx_7 + (long)((char)param_2[2] + -0x61) * 2) < iVar5) ||
       (iVar5 < (char)(param_2[1] - 0x30))) goto LAB_0040629d;
    if (param_2[3] == 0) break;
    if (*param_1 != param_2[3]) goto LAB_0040629d;
    if (local_58 < 0x30) {
      uVar3 = (ulong)local_58;
      local_58 = local_58 + 8;
      puVar4 = (undefined8 *)((long)local_38 + uVar3);
    }
    else {
      puVar4 = local_50;
      local_50 = local_50 + 1;
    }
    param_1 = param_1 + 1;
    iVar8 = iVar8 + 1;
    param_2 = param_2 + 4;
    *(int *)*puVar4 = iVar5;
  }
  if (local_58 < 0x30) {
    local_50 = (undefined8 *)((long)local_38 + (ulong)local_58);
  }
  iVar8 = iVar8 + 1;
  *(int *)*local_50 = iVar5;
LAB_0040629d:
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
    local_38[2] = param_3;
    local_38[3] = param_4;
    local_18 = param_5;
    local_10 = param_6;
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar8;
}

