
ulong sqlite3AffinityType(byte *param_1,long param_2)

{
  byte bVar1;
  byte *pbVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;
  byte *pbVar6;
  ulong uVar7;
  long in_FS_OFFSET;
  bool bVar8;
  int local_14;
  long local_10;
  
  uVar5 = (ulong)*param_1;
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = 0;
  if (*param_1 == 0) {
    iVar4 = 1;
    uVar7 = 0x43;
    if (param_2 == 0) goto LAB_00405ca2;
  }
  else {
    uVar7 = 0x43;
    pbVar6 = (byte *)0x0;
    do {
      while( true ) {
        param_1 = param_1 + 1;
        uVar3 = uVar3 * 0x100 + (uint)(byte)sqlite3UpperToLower[uVar5];
        pbVar2 = param_1;
        if (uVar3 != 0x63686172) break;
        uVar5 = (ulong)*param_1;
        uVar7 = 0x42;
        pbVar6 = param_1;
        if (*param_1 == 0) goto LAB_00405c1b;
      }
      while ((param_1 = pbVar2, uVar3 != 0x636c6f62 && (uVar3 != 0x74657874))) {
        if (uVar3 != 0x626c6f62) {
          bVar8 = (char)uVar7 == 'C';
          if ((uVar3 == 0x7265616c) && (bVar8)) {
            uVar7 = 0x45;
            uVar3 = 0x7265616c;
            goto LAB_00405bf0;
          }
          if ((uVar3 == 0x666c6f61) && (bVar8)) {
            uVar7 = 0x45;
            uVar3 = 0x666c6f61;
            goto LAB_00405bf0;
          }
          if ((uVar3 == 0x646f7562) && (bVar8)) {
            uVar7 = 0x45;
            uVar3 = 0x646f7562;
            goto LAB_00405bf0;
          }
          if ((uVar3 & 0xffffff) != 0x696e74) goto LAB_00405bf0;
          uVar7 = 0x44;
          if (param_2 == 0) goto LAB_00405ca2;
          iVar4 = 1;
          uVar7 = 0x44;
          goto LAB_00405c9e;
        }
        if (((int)uVar7 - 0x43U & 0xfd) != 0) goto LAB_00405bf0;
        if (*param_1 != 0x28) {
          uVar7 = 0x41;
          goto LAB_00405bf0;
        }
        uVar7 = 0x41;
        pbVar2 = param_1 + 1;
        pbVar6 = param_1;
        uVar3 = 0x6c6f6228;
      }
      uVar7 = 0x42;
LAB_00405bf0:
      uVar5 = (ulong)*param_1;
    } while (*param_1 != 0);
LAB_00405c1b:
    if (param_2 == 0) goto LAB_00405ca2;
    local_14 = 0;
    iVar4 = 1;
    if (((byte)uVar7 < 0x43) && (iVar4 = 5, pbVar6 != (byte *)0x0)) {
      bVar1 = *pbVar6;
      if (bVar1 == 0) {
        iVar4 = 1;
      }
      else {
        do {
          if ((sqlite3CtypeMap[bVar1] & 4) != 0) {
            sqlite3GetInt32(pbVar6,&local_14);
            iVar4 = local_14 + 3;
            if (-1 < local_14) {
              iVar4 = local_14;
            }
            iVar4 = (iVar4 >> 2) + 1;
            if (0xff < iVar4) {
              iVar4 = -1;
            }
            goto LAB_00405c9e;
          }
          bVar1 = pbVar6[1];
          pbVar6 = pbVar6 + 1;
        } while (bVar1 != 0);
        iVar4 = 1;
      }
    }
  }
LAB_00405c9e:
  *(char *)(param_2 + 10) = (char)iVar4;
LAB_00405ca2:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7 & 0xffffffff;
}

