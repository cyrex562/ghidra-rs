
void likeFunc(long *param_1,int param_2,long *param_3)

{
  byte bVar1;
  ushort uVar2;
  int iVar3;
  int *piVar4;
  byte *pbVar5;
  ulong *puVar6;
  char *pcVar7;
  uint uVar8;
  byte *pbVar9;
  uint uVar10;
  byte bVar11;
  int iVar12;
  uint *puVar13;
  long lVar14;
  ulong uVar15;
  long lVar16;
  uint local_24;
  
  piVar4 = (int *)*param_3;
  uVar2 = *(ushort *)(piVar4 + 2);
  lVar14 = *(long *)(*param_1 + 0x28);
  puVar13 = *(uint **)(param_1[1] + 8);
  if (((uVar2 >> 1 & 1) == 0) || (*(char *)((long)piVar4 + 10) != '\x01')) {
    if ((uVar2 >> 4 & 1) == 0) {
      if ((uVar2 & 1) == 0) {
        iVar3 = valueBytes(piVar4,1);
      }
      else {
        iVar3 = 0;
      }
    }
    else {
      iVar3 = piVar4[3];
      if ((uVar2 >> 0xe & 1) != 0) {
        iVar3 = *piVar4 + iVar3;
      }
    }
  }
  else {
    iVar3 = piVar4[3];
  }
  if (*(int *)(lVar14 + 0xa8) < iVar3) {
    lVar14 = *param_1;
    pcVar7 = "LIKE or GLOB pattern too complex";
    goto LAB_010e45b0;
  }
  if (param_2 == 3) {
    lVar14 = param_3[2];
    if (lVar14 == 0) {
      return;
    }
    if ((((*(ushort *)(lVar14 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      pbVar5 = *(byte **)(lVar14 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar14 + 8) & 1) != 0) {
        return;
      }
      pbVar5 = (byte *)valueToText(lVar14,1);
    }
    if (pbVar5 == (byte *)0x0) {
      return;
    }
    if (pbVar5 != (byte *)0xffffffffffffffff) {
      bVar1 = *pbVar5;
      uVar15 = (ulong)bVar1;
      if (bVar1 != 0) {
        pbVar9 = pbVar5;
        iVar3 = 0;
        bVar11 = bVar1;
        do {
          iVar12 = iVar3;
          if (bVar11 < 0xc0) {
            pbVar9 = pbVar9 + 1;
            bVar11 = *pbVar9;
          }
          else {
            do {
              pbVar9 = pbVar9 + 1;
              bVar11 = *pbVar9;
            } while ((char)bVar11 < -0x40);
          }
        } while ((bVar11 != 0) && (iVar3 = iVar12 + 1, pbVar9 != (byte *)0xffffffffffffffff));
        if (iVar12 == 0) {
          if (0xbf < bVar1) {
            uVar10 = (uint)(char)pbVar5[1];
            uVar8 = (uint)(byte)sqlite3_db_config_aFlagOp[uVar15 + 0x60];
            if ((char)pbVar5[1] < -0x40) {
              pbVar5 = pbVar5 + 2;
              do {
                uVar8 = uVar10 & 0x3f | uVar8 << 6;
                uVar10 = (uint)(char)*pbVar5;
                pbVar5 = pbVar5 + 1;
              } while ((int)uVar10 < -0x40);
            }
            uVar10 = 0xfffd;
            if ((0x7f < uVar8 && uVar8 >> 1 != 0x7fff) && uVar8 >> 0xb != 0x1b) {
              uVar10 = uVar8;
            }
            uVar15 = (ulong)uVar10;
          }
          uVar8 = (uint)uVar15;
          if ((uVar8 == (byte)*puVar13) || (uVar8 == *(byte *)((long)puVar13 + 1))) {
            uVar10 = *puVar13;
            local_24 = uVar10;
            if (uVar8 == (uVar10 & 0xff)) {
              local_24 = uVar10 & 0xffffff00;
            }
            if (uVar8 == (uVar10 >> 8 & 0xff)) {
              local_24._0_2_ = (ushort)(byte)local_24;
            }
            puVar13 = &local_24;
          }
          goto LAB_010e4614;
        }
      }
    }
    lVar14 = *param_1;
    pcVar7 = "ESCAPE expression must be a single character";
LAB_010e45b0:
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    sqlite3VdbeMemSetStr(lVar14,pcVar7,0xffffffffffffffff,1,0xffffffffffffffff);
    return;
  }
  uVar15 = (ulong)*(byte *)((long)puVar13 + 2);
LAB_010e4614:
  lVar14 = *param_3;
  if (lVar14 != 0) {
    if ((((*(ushort *)(lVar14 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      lVar16 = *(long *)(lVar14 + 0x10);
      lVar14 = param_3[1];
      goto joined_r0x010e4664;
    }
    if ((*(ushort *)(lVar14 + 8) & 1) == 0) {
      lVar16 = valueToText(lVar14,1);
      lVar14 = param_3[1];
      goto joined_r0x010e4664;
    }
  }
  lVar16 = 0;
  lVar14 = param_3[1];
joined_r0x010e4664:
  if (lVar14 != 0) {
    if ((((*(ushort *)(lVar14 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      lVar14 = *(long *)(lVar14 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar14 + 8) & 1) != 0) {
        return;
      }
      lVar14 = valueToText(lVar14,1);
    }
    if ((lVar14 != 0) && (lVar16 != 0)) {
      iVar3 = patternCompare(lVar16,lVar14,puVar13,uVar15);
      puVar6 = (ulong *)*param_1;
      if ((puVar6[1] & 0x2400) == 0) {
        *puVar6 = (ulong)(iVar3 == 0);
        *(undefined2 *)(puVar6 + 1) = 4;
      }
      else {
        vdbeReleaseAndSetInt64();
      }
    }
  }
  return;
}

