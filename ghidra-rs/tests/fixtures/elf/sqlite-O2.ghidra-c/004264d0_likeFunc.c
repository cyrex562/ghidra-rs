
void likeFunc(long *param_1,int param_2,long *param_3)

{
  uint uVar1;
  ulong *puVar2;
  bool bVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  long lVar7;
  byte *pbVar8;
  byte *pbVar9;
  byte bVar10;
  uint *puVar11;
  char *pcVar12;
  long in_FS_OFFSET;
  uint local_3c;
  byte *local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar7 = *(long *)(*param_1 + 0x28);
  puVar11 = *(uint **)(param_1[1] + 8);
  iVar4 = sqlite3ValueBytes(*param_3);
  if (*(int *)(lVar7 + 0xa8) < iVar4) {
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
      lVar7 = *param_1;
      pcVar12 = "LIKE or GLOB pattern too complex";
      goto LAB_00426651;
    }
    goto LAB_00426803;
  }
  if (param_2 == 3) {
    lVar7 = param_3[2];
    if (lVar7 != 0) {
      if (((~*(ushort *)(lVar7 + 8) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
        local_38 = *(byte **)(lVar7 + 0x10);
      }
      else {
        if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_004265c8;
        local_38 = (byte *)valueToText();
      }
      if (local_38 != (byte *)0x0) {
        bVar10 = *local_38;
        if ((bVar10 != 0) && (local_38 != &DAT_ffffffffffffffff)) {
          iVar4 = 0;
          pbVar8 = local_38;
          do {
            pbVar9 = pbVar8 + 1;
            bVar3 = 0xbf < bVar10;
            bVar10 = pbVar8[1];
            if (bVar3) {
              while ((bVar10 & 0xc0) == 0x80) {
                pbVar8 = pbVar9 + 1;
                pbVar9 = pbVar9 + 1;
                bVar10 = *pbVar8;
              }
            }
            iVar4 = iVar4 + 1;
          } while ((pbVar9 != &DAT_ffffffffffffffff) && (pbVar8 = pbVar9, bVar10 != 0));
          if (iVar4 == 1) {
            uVar5 = sqlite3Utf8Read(&local_38);
            if (((byte)*puVar11 == uVar5) || (*(byte *)((long)puVar11 + 1) == uVar5)) {
              uVar1 = *puVar11;
              local_3c = uVar1;
              if (uVar5 == (uVar1 & 0xff)) {
                local_3c = uVar1 & 0xffffff00;
              }
              if ((uVar1 >> 8 & 0xff) == uVar5) {
                local_3c._0_2_ = (ushort)(byte)local_3c;
              }
              puVar11 = &local_3c;
            }
            goto LAB_0042652f;
          }
        }
        *(undefined4 *)((long)param_1 + 0x24) = 1;
        if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
          lVar7 = *param_1;
          pcVar12 = "ESCAPE expression must be a single character";
LAB_00426651:
          sqlite3VdbeMemSetStr(lVar7,pcVar12,0xffffffffffffffff,1,0xffffffffffffffff);
          return;
        }
        goto LAB_00426803;
      }
    }
  }
  else {
    uVar5 = (uint)*(byte *)((long)puVar11 + 2);
LAB_0042652f:
    lVar7 = *param_3;
    lVar6 = 0;
    if (lVar7 != 0) {
      if (((~*(ushort *)(lVar7 + 8) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
        lVar6 = *(long *)(lVar7 + 0x10);
      }
      else if ((*(ushort *)(lVar7 + 8) & 1) == 0) {
        lVar6 = valueToText(lVar7,1);
      }
      else {
        lVar6 = 0;
      }
    }
    lVar7 = param_3[1];
    if (lVar7 != 0) {
      if (((~*(ushort *)(lVar7 + 8) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
        lVar7 = *(long *)(lVar7 + 0x10);
      }
      else {
        if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_004265c8;
        lVar7 = valueToText(lVar7,1);
      }
      if ((lVar7 != 0) && (lVar6 != 0)) {
        iVar4 = patternCompare(lVar6,lVar7,puVar11,uVar5);
        puVar2 = (ulong *)*param_1;
        if ((*(byte *)((long)puVar2 + 9) & 0x24) != 0) {
          if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
            vdbeReleaseAndSetInt64();
            return;
          }
          goto LAB_00426803;
        }
        *puVar2 = (ulong)(iVar4 == 0);
        *(undefined2 *)(puVar2 + 1) = 4;
      }
    }
  }
LAB_004265c8:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00426803:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

