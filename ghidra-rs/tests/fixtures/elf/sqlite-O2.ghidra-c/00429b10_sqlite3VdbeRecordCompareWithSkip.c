
int sqlite3VdbeRecordCompareWithSkip(uint param_1,byte *param_2,long *param_3,uint param_4)

{
  ushort uVar1;
  int iVar2;
  long lVar3;
  double dVar4;
  byte bVar5;
  ulong uVar6;
  int iVar7;
  undefined8 uVar8;
  byte bVar9;
  long lVar10;
  uint uVar11;
  int iVar12;
  byte *pbVar13;
  ulong *puVar14;
  long lVar15;
  long lVar16;
  uint uVar17;
  uint uVar18;
  ulong uVar19;
  long in_FS_OFFSET;
  uint local_80;
  uint local_7c;
  uint local_78;
  undefined4 uStack_74;
  undefined2 local_70;
  undefined1 local_6e;
  int local_6c;
  byte *local_68;
  undefined8 local_50;
  long local_40;
  
  lVar10 = param_3[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_4 == 0) {
    if ((char)*param_2 < '\0') {
      bVar5 = sqlite3GetVarint32(param_2,&local_80);
      uVar19 = (ulong)bVar5;
    }
    else {
      uVar19 = 1;
      local_80 = (uint)*param_2;
    }
    lVar10 = lVar10 + 0x38;
    uVar11 = local_80;
  }
  else {
    if ((char)param_2[1] < '\0') {
      iVar12 = sqlite3GetVarint32(param_2 + 1,&local_78);
      bVar5 = *param_2;
      uVar17 = (uint)bVar5;
      uVar19 = (ulong)(iVar12 + 1U & 0xff);
      uVar11 = local_78;
      local_80 = uVar17;
      if (local_78 < 0x80) goto LAB_00429b5d;
      uVar11 = (local_78 >> 1) - 6;
    }
    else {
      bVar5 = *param_2;
      uVar19 = 2;
      uVar11 = (uint)param_2[1];
      local_80 = (uint)bVar5;
LAB_00429b5d:
      uVar17 = (uint)bVar5;
      uVar11 = (uint)(byte)(&sqlite3SmallTypeSizes)[uVar11];
    }
    uVar11 = uVar11 + uVar17;
    lVar10 = lVar10 + 0x70;
  }
  if (param_1 < uVar11) {
    uVar8 = 0x146e5;
LAB_00429b8a:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar8,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    *(undefined1 *)((long)param_3 + 0x13) = 0xb;
    iVar12 = 0;
LAB_00429cba:
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return iVar12;
  }
  while( true ) {
    uVar17 = param_4 + 1;
    uVar1 = *(ushort *)(lVar10 + -0x30);
    pbVar13 = param_2 + uVar19;
    if ((uVar1 & 0x24) == 0) break;
    bVar5 = *pbVar13;
    local_7c = (uint)bVar5;
    if (9 < local_7c) {
LAB_0042a10e:
      lVar15 = *param_3;
      iVar12 = 1;
      lVar16 = (long)(int)param_4;
      goto LAB_00429dc7;
    }
    if (bVar5 == 0) {
LAB_00429fc0:
      lVar15 = *param_3;
      iVar12 = -1;
      lVar16 = (long)(int)param_4;
      goto LAB_00429dc7;
    }
    puVar14 = (ulong *)(param_2 + uVar11);
    if (bVar5 == 7) {
      serialGet_isra_0(puVar14,7,&local_78);
      if ((double)*(long *)(lVar10 + -0x38) < (double)CONCAT44(uStack_74,local_78))
      goto LAB_00429dbc;
      if ((double)*(long *)(lVar10 + -0x38) <= (double)CONCAT44(uStack_74,local_78))
      goto LAB_00429c70;
      goto LAB_00429fc0;
    }
    switch(bVar5) {
    default:
      uVar6 = (ulong)(bVar5 - 8);
      break;
    case 1:
      uVar6 = (ulong)(char)(byte)*puVar14;
      break;
    case 2:
      uVar6 = (ulong)(int)CONCAT11((byte)*puVar14,*(byte *)((long)puVar14 + 1));
      break;
    case 3:
      uVar6 = (ulong)(int)CONCAT12((byte)*puVar14,
                                   *(ushort *)((long)puVar14 + 1) << 8 |
                                   *(ushort *)((long)puVar14 + 1) >> 8);
      break;
    case 4:
      uVar18 = (uint)*puVar14;
      uVar6 = (ulong)(int)(uVar18 >> 0x18 | (uVar18 & 0xff0000) >> 8 | (uVar18 & 0xff00) << 8 |
                          uVar18 << 0x18);
      break;
    case 5:
      uVar18 = *(uint *)((long)puVar14 + 2);
      uVar6 = CONCAT44((int)CONCAT11((byte)*puVar14,*(byte *)((long)puVar14 + 1)),
                       uVar18 >> 0x18 | (uVar18 & 0xff0000) >> 8 | (uVar18 & 0xff00) << 8 |
                       uVar18 << 0x18);
      break;
    case 6:
      uVar6 = *puVar14;
      uVar6 = uVar6 >> 0x38 | (uVar6 & 0xff000000000000) >> 0x28 | (uVar6 & 0xff0000000000) >> 0x18
              | (uVar6 & 0xff00000000) >> 8 | (uVar6 & 0xff000000) << 8 | (uVar6 & 0xff0000) << 0x18
              | (uVar6 & 0xff00) << 0x28 | uVar6 << 0x38;
    }
    if ((long)uVar6 < *(long *)(lVar10 + -0x38)) goto LAB_00429fc0;
    if (*(long *)(lVar10 + -0x38) < (long)uVar6) goto LAB_0042a10e;
LAB_00429c70:
    if (*(ushort *)(param_3 + 2) == uVar17) goto LAB_00429cb0;
    uVar6 = (ulong)local_7c;
LAB_00429c7e:
    iVar12 = 1;
    uVar11 = uVar11 + (byte)(&sqlite3SmallTypeSizes)[uVar6];
LAB_00429c90:
    uVar18 = (int)uVar19 + iVar12;
    uVar19 = (ulong)uVar18;
    lVar10 = lVar10 + 0x38;
    if ((local_80 <= uVar18) || (param_4 = uVar17, param_1 < uVar11)) goto LAB_00429cb0;
  }
  if ((uVar1 & 8) == 0) {
    if ((uVar1 & 2) == 0) {
      local_7c = (uint)*pbVar13;
      if ((uVar1 & 0x10) == 0) {
        if (local_7c != 0) goto LAB_00429dbc;
        if (*(ushort *)(param_3 + 2) != uVar17) {
          uVar6 = 0;
          goto LAB_00429c7e;
        }
      }
      else {
        if (0x7f < *pbVar13) {
          sqlite3GetVarint32(pbVar13,&local_7c);
        }
        if ((local_7c < 0xc) || ((local_7c & 1) != 0)) goto LAB_00429fc0;
        iVar7 = (local_7c >> 1) - 6;
        if (param_1 < iVar7 + uVar11) {
          uVar8 = 0x14750;
          goto LAB_00429b8a;
        }
        uVar6 = (ulong)uVar11;
        if ((uVar1 & 0x4000) == 0) {
          iVar2 = *(int *)(lVar10 + -0x2c);
          iVar12 = iVar7;
          if (iVar2 <= iVar7) {
            iVar12 = iVar2;
          }
          iVar12 = memcmp(param_2 + uVar6,*(void **)(lVar10 + -0x28),(long)iVar12);
          if (iVar12 == 0) {
            iVar12 = iVar7 - iVar2;
            goto LAB_00429eb3;
          }
LAB_0042a18b:
          lVar15 = *param_3;
          lVar16 = (long)(int)param_4;
          goto LAB_00429dc7;
        }
        if (iVar7 != 0) {
          pbVar13 = param_2 + uVar6;
          do {
            if (*pbVar13 != 0) goto LAB_00429dbc;
            pbVar13 = pbVar13 + 1;
          } while (pbVar13 != param_2 + (ulong)((local_7c >> 1) - 7) + uVar6 + 1);
        }
        iVar12 = iVar7 - *(int *)(lVar10 + -0x38);
LAB_00429eb3:
        if (iVar12 != 0) goto LAB_0042a18b;
        if (*(ushort *)(param_3 + 2) != uVar17) {
          uVar6 = (ulong)local_7c;
          if (local_7c < 0x80) goto LAB_00429c7e;
          uVar6 = (ulong)(local_7c >> 7);
          uVar11 = (uVar11 - 6) + (local_7c >> 1);
          iVar12 = 1;
          do {
            iVar12 = iVar12 + 1;
            uVar6 = uVar6 >> 7;
          } while (uVar6 != 0);
          goto LAB_00429c90;
        }
      }
LAB_00429cb0:
      *(undefined1 *)((long)param_3 + 0x16) = 1;
      iVar12 = (int)*(char *)((long)param_3 + 0x12);
      goto LAB_00429cba;
    }
    local_7c = (uint)*pbVar13;
    if (0x7f < local_7c) {
      sqlite3GetVarint32(pbVar13,&local_7c);
    }
    if (local_7c < 0xc) goto LAB_00429fc0;
    if ((local_7c & 1) != 0) {
      iVar7 = (local_7c >> 1) - 6;
      local_6c = iVar7;
      if ((iVar7 + uVar11 <= param_1) &&
         (lVar15 = *param_3, (int)param_4 < (int)(uint)*(ushort *)(lVar15 + 8))) {
        lVar16 = (long)(int)param_4;
        lVar3 = *(long *)(lVar15 + 0x20 + lVar16 * 8);
        if (lVar3 == 0) {
          iVar2 = *(int *)(lVar10 + -0x2c);
          iVar12 = iVar2;
          if (iVar7 <= iVar2) {
            iVar12 = iVar7;
          }
          iVar12 = memcmp(param_2 + uVar11,*(void **)(lVar10 + -0x28),(long)iVar12);
          if (iVar12 != 0) goto LAB_00429dc7;
          iVar12 = iVar7 - iVar2;
        }
        else {
          local_6e = *(undefined1 *)(lVar15 + 4);
          local_50 = *(undefined8 *)(lVar15 + 0x10);
          local_70 = 2;
          local_68 = param_2 + uVar11;
          iVar12 = vdbeCompareMemString(&local_78,lVar10 + -0x38,lVar3,(long)param_3 + 0x13);
        }
        goto LAB_00429eb3;
      }
      uVar8 = 0x14732;
      goto LAB_00429b8a;
    }
  }
  else {
    bVar5 = *pbVar13;
    uVar18 = (uint)bVar5;
    local_7c = (uint)bVar5;
    if (local_7c < 10) {
      if (bVar5 != 0) {
        sqlite3VdbeSerialGet(param_2 + uVar11,bVar5,&local_78);
        if (uVar18 == 7) {
          dVar4 = (double)CONCAT44(uStack_74,local_78);
        }
        else {
          dVar4 = (double)CONCAT44(uStack_74,local_78);
        }
        if (*(double *)(lVar10 + -0x38) <= dVar4) {
          if (dVar4 <= *(double *)(lVar10 + -0x38)) goto LAB_00429c70;
          goto LAB_00429dbc;
        }
      }
      goto LAB_00429fc0;
    }
  }
LAB_00429dbc:
  lVar15 = *param_3;
  iVar12 = 1;
  lVar16 = (long)(int)param_4;
LAB_00429dc7:
  bVar5 = *(byte *)(*(long *)(lVar15 + 0x18) + lVar16);
  if (bVar5 == 0) goto LAB_00429cba;
  if ((bVar5 & 2) != 0) {
    bVar9 = 1;
    if (local_7c != 0) {
      bVar9 = (byte)*(undefined2 *)(lVar10 + -0x30) & 1;
    }
    if ((bVar5 & 1) == bVar9) goto LAB_00429cba;
  }
  iVar12 = -iVar12;
  goto LAB_00429cba;
}

