
/* WARNING: Type propagation algorithm not settling */

ulong sqlite3VdbeRecordCompareWithSkip(uint param_1,byte *param_2,long *param_3,int param_4)

{
  ulong *puVar1;
  undefined4 uVar2;
  byte bVar3;
  ushort uVar4;
  byte bVar5;
  bool bVar6;
  int iVar7;
  uint uVar8;
  compiler_rt_comparef_Order cVar9;
  uint uVar10;
  u8 *vr;
  long lVar11;
  uint uVar12;
  uint uVar13;
  f64 fVar14;
  ulong uVar15;
  long lVar16;
  byte *pbVar17;
  double *pdVar18;
  uint uVar19;
  ulong uVar20;
  ulong uVar21;
  uint uVar22;
  f128 fVar23;
  f128 fVar24;
  double a;
  f64 local_a8;
  undefined2 local_a0;
  undefined1 local_9e;
  uint local_9c;
  byte *local_98;
  undefined8 local_80;
  ulong local_68;
  
  pdVar18 = (double *)param_3[1];
  if (param_4 == 0) {
    bVar5 = *param_2;
    uVar12 = (uint)bVar5;
    if ((char)bVar5 < '\0') {
      bVar3 = param_2[1];
      if ((char)bVar3 < '\0') {
        if ((char)param_2[2] < 0) {
          uVar8 = sqlite3GetVarint(param_2,&local_a8);
          uVar8 = uVar8 & 0xff;
          uVar12 = SUB84(local_a8,0);
          if ((ulong)local_a8 >> 0x20 != 0) {
            uVar12 = 0xffffffff;
          }
        }
        else {
          uVar8 = 3;
          uVar12 = (bVar5 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_2[2];
        }
      }
      else {
        uVar8 = 2;
        uVar12 = (bVar5 & 0x7f) << 7 | (uint)bVar3;
      }
    }
    else {
      uVar8 = 1;
    }
    uVar21 = 0;
    uVar22 = uVar12;
    goto joined_r0x01070a7c;
  }
  bVar5 = param_2[1];
  fVar14 = (f64)(ulong)bVar5;
  if ((char)bVar5 < '\0') {
    bVar3 = param_2[2];
    if ((char)bVar3 < '\0') {
      if (-1 < (char)param_2[3]) {
        iVar7 = 3;
        fVar14 = (f64)(ulong)((bVar5 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_2[3]);
        goto LAB_010709d8;
      }
      iVar7 = sqlite3GetVarint(param_2 + 1,&local_a8);
      fVar14 = local_a8;
      if ((ulong)local_a8 >> 0x20 == 0) goto LAB_010709d8;
      uVar22 = (uint)*param_2;
      uVar8 = iVar7 + 1U & 0xff;
      uVar12 = 0xffffffff;
    }
    else {
      iVar7 = 2;
      fVar14 = (f64)(ulong)((bVar5 & 0x7f) << 7 | (uint)bVar3);
LAB_010709d8:
      uVar22 = (uint)*param_2;
      uVar12 = SUB84(fVar14,0);
      uVar8 = iVar7 + 1U & 0xff;
      if (uVar12 < 0x80) goto LAB_010709f8;
    }
    uVar12 = uVar12 - 0xc >> 1;
  }
  else {
    uVar22 = (uint)*param_2;
    uVar8 = 2;
LAB_010709f8:
    uVar12 = (uint)(byte)sqlite3SmallTypeSizes[(ulong)fVar14 & 0xffffffff];
  }
  uVar12 = uVar12 + uVar22;
  pdVar18 = pdVar18 + 7;
  uVar21 = 1;
joined_r0x01070a7c:
  if (param_1 < uVar12) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x146e5,&DAT_01004379);
    *(undefined1 *)((long)param_3 + 0x13) = 0xb;
    return 0;
  }
  do {
    uVar4 = *(ushort *)(pdVar18 + 1);
    if ((uVar4 & 0x24) != 0) {
      bVar5 = param_2[uVar8];
      uVar20 = (ulong)bVar5;
      uVar13 = (uint)bVar5;
      if (bVar5 < 10) {
        if (bVar5 == 7) {
          pbVar17 = param_2 + uVar12;
          uVar13 = (uint)*pbVar17 << 0x18 | (uint)pbVar17[1] << 0x10;
          uVar15 = (ulong)pbVar17[4] << 0x18 | (ulong)pbVar17[5] << 0x10;
          uVar20 = (ulong)(uVar13 | (uint)(*(ushort *)(pbVar17 + 2) >> 8) |
                                    (*(ushort *)(pbVar17 + 2) & 0xff00ff) << 8) << 0x20;
          fVar14 = (f64)(uVar15 | uVar20 | (ulong)pbVar17[7] | (ulong)pbVar17[6] << 8);
          local_a0 = 8;
          if ((((uVar15 != 0 || (uVar20 & 0xfffffffffffff) != 0) || (ulong)pbVar17[7] != 0) ||
              (ulong)pbVar17[6] != 0) && (~uVar13 & 0x7ff00000) == 0) {
            local_a0 = 1;
          }
          local_a8 = fVar14;
          fVar23 = __floatditf((i64)*pdVar18);
          fVar24 = __extenddftf2(fVar14);
          cVar9 = __cmptf2(fVar23,fVar24);
          if (cVar9 < eq) {
LAB_01070f18:
            uVar19 = 7;
            uVar15 = 1;
            goto LAB_01070f7c;
          }
          cVar9 = __getf2(fVar23,fVar24);
          uVar20 = 7;
          uVar19 = 7;
          uVar13 = -(uint)(eq < cVar9);
joined_r0x01070ee8:
          uVar15 = (ulong)uVar13;
          goto joined_r0x01070e34;
        }
        if (bVar5 == 0) goto LAB_01070f10;
        puVar1 = (ulong *)(param_2 + uVar12);
        uVar19 = (uint)bVar5;
        if (bVar5 < 4) {
          if (uVar19 == 1) {
            uVar15 = (ulong)(char)(byte)*puVar1;
          }
          else {
            if (uVar19 != 2) {
              if (uVar19 != 3) goto LAB_01070ce0;
              bVar5 = *(byte *)((long)puVar1 + 1);
              bVar3 = *(byte *)((long)puVar1 + 2);
              uVar15 = (long)(char)(byte)*puVar1 << 0x10;
              goto LAB_01070cd4;
            }
            uVar15 = (ulong)CONCAT11((byte)*puVar1,*(byte *)((long)puVar1 + 1));
          }
        }
        else if (uVar19 == 4) {
          uVar15 = (long)(int)((uint)(byte)*puVar1 << 0x18) |
                   (ulong)*(byte *)((long)puVar1 + 1) << 0x10;
          bVar5 = *(byte *)((long)puVar1 + 2);
          bVar3 = *(byte *)((long)puVar1 + 3);
LAB_01070cd4:
          uVar15 = uVar15 | (ulong)bVar5 << 8 | (ulong)bVar3;
        }
        else if (uVar19 == 5) {
          uVar19 = (*(uint *)((long)puVar1 + 2) & 0xff00ff00) >> 8 |
                   (*(uint *)((long)puVar1 + 2) & 0xff00ff) << 8;
          uVar15 = CONCAT44((int)CONCAT11((byte)*puVar1,*(byte *)((long)puVar1 + 1)),
                            uVar19 >> 0x10 | uVar19 << 0x10);
        }
        else if (uVar19 == 6) {
          uVar15 = (*puVar1 & 0xff00ff00ff00ff00) >> 8 | (*puVar1 & 0xff00ff00ff00ff) << 8;
          uVar15 = (uVar15 & 0xffff0000ffff0000) >> 0x10 | (uVar15 & 0xffff0000ffff) << 0x10;
          uVar15 = uVar15 >> 0x20 | uVar15 << 0x20;
        }
        else {
LAB_01070ce0:
          uVar15 = (ulong)(uVar19 - 8);
        }
        if ((long)uVar15 < (long)*pdVar18) goto LAB_01070f10;
        if ((long)uVar15 <= (long)*pdVar18) goto LAB_01070d20;
      }
LAB_01070f08:
      uVar19 = uVar13;
      uVar15 = 1;
LAB_01070f7c:
      bVar6 = uVar19 == 0;
LAB_01070f84:
      bVar5 = *(byte *)(*(long *)(*param_3 + 0x18) + (uVar21 & 0xffffffff));
      if (bVar5 == 0) {
        return uVar15;
      }
      if ((bVar5 >> 1 & 1) != 0) {
        if (bVar6) {
          if ((bVar5 & 1) == 1) {
            return uVar15;
          }
        }
        else if ((bVar5 & 1) == (*(ushort *)(pdVar18 + 1) & 1)) {
          return uVar15;
        }
      }
      return (ulong)(uint)-(int)uVar15;
    }
    if ((uVar4 >> 3 & 1) == 0) {
      pbVar17 = param_2 + uVar8;
      if ((uVar4 >> 1 & 1) == 0) {
        bVar5 = *pbVar17;
        uVar20 = (ulong)bVar5;
        uVar19 = (uint)bVar5;
        if ((uVar4 >> 4 & 1) != 0) {
          if ((char)bVar5 < '\0') {
            bVar5 = pbVar17[1];
            if ((char)bVar5 < '\0') {
              if ((char)pbVar17[2] < 0) {
                sqlite3GetVarint(pbVar17,&local_68);
                uVar13 = (uint)local_68;
                if (local_68 >> 0x20 != 0) {
                  uVar13 = 0xffffffff;
                }
                uVar20 = (ulong)uVar13;
              }
              else {
                uVar20 = (ulong)((uVar19 & 0x7f) << 0xe | (bVar5 & 0x7f) << 7 |
                                (int)(char)pbVar17[2]);
              }
            }
            else {
              uVar20 = (ulong)((uVar19 & 0x7f) << 7 | (uint)bVar5);
            }
          }
          uVar19 = (uint)uVar20;
          uVar15 = 0xffffffff;
          if ((uVar19 < 0xc) || ((uVar20 & 1) != 0)) goto LAB_01070f7c;
          uVar10 = uVar19 - 0xc >> 1;
          uVar15 = (ulong)uVar10;
          if (param_1 < uVar10 + uVar12) {
            uVar2 = 0x14750;
            goto LAB_01071010;
          }
          if ((*(ushort *)(pdVar18 + 1) >> 0xe & 1) != 0) {
            if (uVar19 - 0xc != 0) {
              pbVar17 = param_2 + uVar12;
              do {
                if (*pbVar17 != 0) {
                  bVar6 = false;
                  uVar15 = 1;
                  goto LAB_01070f84;
                }
                uVar15 = uVar15 - 1;
                pbVar17 = pbVar17 + 1;
              } while (uVar15 != 0);
            }
            uVar13 = uVar10 - *(int *)pdVar18;
            goto joined_r0x01070ee8;
          }
          uVar19 = *(uint *)((long)pdVar18 + 0xc);
          vr = (u8 *)pdVar18[2];
          uVar13 = uVar10 - uVar19;
          if ((int)uVar19 <= (int)uVar10) {
            uVar10 = uVar19;
          }
LAB_01070ea8:
          uVar19 = (uint)uVar20;
          uVar10 = memcmp(param_2 + uVar12,vr,(long)(int)uVar10);
          uVar15 = (ulong)uVar10;
          if (uVar10 != 0) {
            uVar19 = 7;
            goto LAB_01070f7c;
          }
          goto joined_r0x01070ee8;
        }
        if (uVar19 != 0) {
          uVar15 = 1;
          goto LAB_01070f7c;
        }
      }
      else {
        bVar5 = *pbVar17;
        uVar20 = (ulong)bVar5;
        if ((char)bVar5 < '\0') {
          bVar3 = pbVar17[1];
          if (-1 < (char)bVar3) {
            uVar20 = (ulong)((bVar5 & 0x7f) << 7 | (uint)bVar3);
            goto LAB_01070dc4;
          }
          if (-1 < (char)pbVar17[2]) {
            uVar20 = (ulong)((bVar5 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)pbVar17[2]);
            goto LAB_01070dc4;
          }
          sqlite3GetVarint(pbVar17,&local_68);
          uVar20 = local_68;
          if (local_68 >> 0x20 == 0) goto LAB_01070dc4;
          uVar20 = 0xffffffff;
        }
        else {
LAB_01070dc4:
          uVar13 = (uint)uVar20;
          if ((uint)uVar20 < 0xc) goto LAB_01070f10;
          if ((uVar20 & 1) == 0) goto LAB_01070f18;
        }
        uVar19 = (uint)uVar20;
        local_9c = uVar19 - 0xc >> 1;
        if ((param_1 < local_9c + uVar12) || (lVar16 = *param_3, *(ushort *)(lVar16 + 8) <= uVar21))
        {
          uVar2 = 0x14732;
LAB_01071010:
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar2,&DAT_01004379);
          *(undefined1 *)((long)param_3 + 0x13) = 0xb;
          return 0;
        }
        lVar11 = *(long *)(lVar16 + uVar21 * 8 + 0x20);
        if (lVar11 == 0) {
          uVar19 = *(uint *)((long)pdVar18 + 0xc);
          vr = (u8 *)pdVar18[2];
          uVar13 = local_9c - uVar19;
          uVar10 = local_9c;
          if ((int)uVar19 <= (int)local_9c) {
            uVar10 = uVar19;
          }
          goto LAB_01070ea8;
        }
        local_9e = *(undefined1 *)(lVar16 + 4);
        local_80 = *(undefined8 *)(lVar16 + 0x10);
        local_a0 = 2;
        local_98 = param_2 + uVar12;
        uVar15 = vdbeCompareMemString(&local_a8,pdVar18,lVar11,(long)param_3 + 0x13);
        uVar13 = (uint)uVar15;
joined_r0x01070e34:
        if (uVar13 != 0) goto LAB_01070f7c;
      }
LAB_01070d20:
      if (uVar21 + 1 == (ulong)*(ushort *)(param_3 + 2)) break;
      if ((uint)uVar20 < 0x80) goto LAB_01070d4c;
      uVar15 = uVar20 & 0xffffffff;
      uVar13 = (uint)uVar20 - 0xc >> 1;
    }
    else {
      bVar5 = param_2[uVar8];
      uVar20 = (ulong)bVar5;
      uVar19 = (uint)bVar5;
      uVar13 = (uint)bVar5;
      if (9 < bVar5) goto LAB_01070f08;
      if (bVar5 == 0) {
LAB_01070f10:
        uVar19 = uVar13;
        uVar15 = 0xffffffff;
        goto LAB_01070f7c;
      }
      sqlite3VdbeSerialGet(param_2 + uVar12,bVar5,&local_a8);
      a = *pdVar18;
      if (bVar5 != 7) {
        fVar23 = __floatditf((i64)local_a8);
        fVar24 = __extenddftf2((f64)a);
        cVar9 = __cmptf2(fVar23,fVar24);
        if (lt < cVar9) {
          cVar9 = __getf2(fVar23,fVar24);
          if (eq < cVar9) {
            uVar15 = 1;
            goto LAB_01070f7c;
          }
          goto LAB_01070d20;
        }
LAB_01070f44:
        uVar19 = 7;
        uVar15 = 0xffffffff;
        goto LAB_01070f7c;
      }
      if ((double)local_a8 < a) goto LAB_01070f44;
      if (a < (double)local_a8) goto LAB_01070f18;
      if (uVar21 + 1 == (ulong)*(ushort *)(param_3 + 2)) break;
      uVar20 = 7;
LAB_01070d4c:
      uVar15 = uVar20 & 0xffffffff;
      uVar13 = (uint)(byte)sqlite3SmallTypeSizes[uVar15];
    }
    do {
      uVar15 = uVar15 >> 7;
      uVar8 = uVar8 + 1;
    } while (uVar15 != 0);
    if (uVar22 <= uVar8) break;
    uVar12 = uVar13 + uVar12;
    pdVar18 = pdVar18 + 7;
    uVar21 = uVar21 + 1;
  } while (uVar12 <= param_1);
  *(undefined1 *)((long)param_3 + 0x16) = 1;
  return (long)*(char *)((long)param_3 + 0x12);
}

