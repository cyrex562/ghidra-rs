
ulonglong FUN_140042eb0(uint param_1,byte *param_2,longlong *param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  longlong lVar4;
  double dVar5;
  char cVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  byte *pbVar10;
  ushort uVar11;
  uint uVar12;
  ulonglong uVar13;
  undefined8 uVar14;
  double *pdVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  double dVar19;
  bool bVar20;
  double local_a0;
  undefined2 local_98;
  undefined1 local_96;
  uint local_94;
  byte *local_90;
  undefined8 local_78;
  byte *local_68;
  ulonglong local_60;
  undefined1 *local_58;
  longlong *local_50;
  uint local_48;
  uint local_44;
  
  pdVar15 = (double *)param_3[1];
  if (param_4 == 0) {
    bVar1 = *param_2;
    uVar7 = (uint)bVar1;
    if ((char)bVar1 < '\0') {
      bVar2 = param_2[1];
      if ((char)bVar2 < '\0') {
        if (-1 < (char)param_2[2]) {
          uVar7 = (bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)param_2[2];
          uVar13 = 3;
          uVar17 = 0;
          uVar18 = uVar7;
          goto joined_r0x000140043564;
        }
        uVar13 = FUN_140029720(param_2,(ulonglong *)&local_a0);
        uVar7 = -(uint)((ulonglong)local_a0 >> 0x20 != 0) | SUB84(local_a0,0);
        uVar13 = uVar13 & 0xff;
      }
      else {
        uVar7 = (bVar1 & 0x7f) << 7 | (uint)bVar2;
        uVar13 = 2;
      }
    }
    else {
      uVar13 = 1;
    }
    uVar17 = 0;
    uVar18 = uVar7;
    goto joined_r0x000140043564;
  }
  bVar1 = param_2[1];
  dVar19 = (double)(ulonglong)bVar1;
  if ((char)bVar1 < '\0') {
    bVar2 = param_2[2];
    if ((char)bVar2 < '\0') {
      if (-1 < (char)param_2[3]) {
        cVar6 = '\x03';
        dVar19 = (double)(ulonglong)
                         ((bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)param_2[3]);
        goto LAB_14004359b;
      }
      uVar14 = FUN_140029720(param_2 + 1,(ulonglong *)&local_a0);
      cVar6 = (char)uVar14;
      if ((ulonglong)local_a0 >> 0x20 == 0) {
        dVar19 = local_a0;
        goto LAB_14004359b;
      }
      uVar13 = (ulonglong)(byte)(cVar6 + 1);
      uVar7 = (uint)*param_2;
      uVar18 = 0xffffffff;
    }
    else {
      cVar6 = '\x02';
      dVar19 = (double)(ulonglong)((bVar1 & 0x7f) << 7 | (uint)bVar2);
LAB_14004359b:
      uVar13 = (ulonglong)(byte)(cVar6 + 1);
      uVar7 = (uint)*param_2;
      uVar18 = SUB84(dVar19,0);
      if (uVar18 < 0x80) goto LAB_1400435b6;
    }
    uVar18 = uVar18 - 0xc >> 1;
  }
  else {
    uVar7 = (uint)*param_2;
    uVar13 = 2;
LAB_1400435b6:
    uVar18 = (uint)(byte)(&DAT_1400ff5a0)[(ulonglong)dVar19 & 0xffffffff];
  }
  uVar18 = uVar18 + uVar7;
  pdVar15 = pdVar15 + 7;
  uVar17 = 1;
joined_r0x000140043564:
  if (param_1 < uVar18) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x146e5)
    ;
    *(undefined1 *)((longlong)param_3 + 0x13) = 0xb;
    return 0;
  }
  local_58 = (undefined1 *)((longlong)param_3 + 0x13);
  local_68 = param_2;
  local_48 = param_1;
  local_44 = uVar7;
  do {
    dVar19 = pdVar15[1];
    if (((ulonglong)dVar19 & 0x24) == 0) {
      if (((ulonglong)dVar19 & 8) == 0) {
        if (((ulonglong)dVar19 & 2) != 0) {
          bVar1 = param_2[uVar13];
          uVar16 = (ulonglong)bVar1;
          if ((char)bVar1 < '\0') {
            pbVar10 = param_2 + uVar13;
            bVar2 = pbVar10[1];
            if (-1 < (char)bVar2) {
              uVar16 = (ulonglong)((bVar1 & 0x7f) << 7 | (uint)bVar2);
              goto LAB_14004330e;
            }
            if (-1 < (char)pbVar10[2]) {
              uVar16 = (ulonglong)
                       ((bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)pbVar10[2]);
              goto LAB_14004330e;
            }
            FUN_140029720(pbVar10,&local_60);
            uVar12 = 0xffffffff;
            uVar16 = local_60;
            if (local_60 >> 0x20 == 0) goto LAB_14004330e;
          }
          else {
LAB_14004330e:
            uVar12 = (uint)uVar16;
            if (uVar12 < 0xc) {
              uVar16 = 0xffffffff;
              goto LAB_1400436f8;
            }
            if ((uVar16 & 1) == 0) {
              uVar12 = 7;
              uVar16 = 1;
              goto LAB_1400436f8;
            }
          }
          uVar8 = uVar12 - 0xc >> 1;
          local_94 = uVar8;
          if ((param_1 < uVar8 + uVar18) || (lVar3 = *param_3, *(ushort *)(lVar3 + 8) <= uVar17)) {
            uVar14 = 0x14732;
LAB_14004376c:
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          uVar14);
            *local_58 = 0xb;
            return 0;
          }
          lVar4 = *(longlong *)(lVar3 + 0x20 + uVar17 * 8);
          if (lVar4 == 0) {
LAB_14004341a:
            uVar7 = *(uint *)((longlong)pdVar15 + 0xc);
            uVar16 = (ulonglong)(uVar8 - uVar7);
            if ((int)uVar8 < (int)uVar7) {
              uVar7 = uVar8;
            }
            local_50 = param_3;
            uVar7 = FUN_1400d1db0((longlong)(param_2 + uVar18),(longlong)pdVar15[2],
                                  (longlong)(int)uVar7);
            if (uVar7 != 0) {
              uVar12 = 7;
              uVar16 = (ulonglong)uVar7;
              param_3 = local_50;
              goto LAB_1400436f8;
            }
          }
          else {
            local_96 = *(undefined1 *)(lVar3 + 4);
            local_78 = *(undefined8 *)(lVar3 + 0x10);
            local_98 = 2;
            local_90 = param_2 + uVar18;
            local_50 = param_3;
            uVar16 = FUN_140045b60((ulonglong *)&local_a0,(ulonglong *)pdVar15,lVar4,local_58);
            uVar16 = uVar16 & 0xffffffff;
          }
          param_3 = local_50;
          param_1 = local_48;
          goto LAB_14004344f;
        }
        bVar1 = param_2[uVar13];
        uVar12 = (uint)bVar1;
        if (((ulonglong)dVar19 & 0x10) != 0) {
          if ((char)bVar1 < '\0') {
            pbVar10 = param_2 + uVar13;
            bVar2 = pbVar10[1];
            if ((char)bVar2 < '\0') {
              if ((char)pbVar10[2] < 0) {
                FUN_140029720(pbVar10,&local_60);
                uVar12 = -(uint)(local_60 >> 0x20 != 0) | (uint)local_60;
                uVar7 = local_44;
              }
              else {
                uVar12 = (bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)pbVar10[2];
              }
            }
            else {
              uVar12 = (bVar1 & 0x7f) << 7 | (uint)bVar2;
            }
          }
          uVar16 = 0xffffffff;
          if ((uVar12 < 0xc) || ((uVar12 & 1) != 0)) goto LAB_1400436f8;
          uVar8 = uVar12 - 0xc >> 1;
          if (param_1 < uVar8 + uVar18) {
            uVar14 = 0x14750;
            goto LAB_14004376c;
          }
          if ((*(byte *)((longlong)pdVar15 + 9) & 0x40) == 0) goto LAB_14004341a;
          if (uVar12 - 0xc != 0) {
            uVar16 = 0;
            do {
              if (param_2[uVar16 + uVar18] != 0) {
                uVar16 = 1;
                bVar20 = false;
                goto LAB_1400436fe;
              }
              uVar16 = uVar16 + 1;
            } while (uVar8 != uVar16);
          }
          uVar8 = uVar8 - *(int *)pdVar15;
          uVar16 = (ulonglong)uVar8;
          goto joined_r0x0001400434ed;
        }
        if (bVar1 != 0) {
          uVar16 = 1;
          goto LAB_1400436f8;
        }
        goto LAB_14004345c;
      }
      bVar1 = param_2[uVar13];
      uVar12 = (uint)bVar1;
      uVar16 = 1;
      if (9 < bVar1) goto LAB_1400436f8;
      if (bVar1 == 0) {
        uVar12 = 0;
        uVar16 = 0xffffffff;
        goto LAB_1400436f8;
      }
      FUN_140040010(param_2 + uVar18,(uint)bVar1,(ulonglong *)&local_a0);
      dVar19 = *pdVar15;
      param_2 = local_68;
      param_1 = local_48;
      uVar7 = local_44;
      if (bVar1 != 7) {
        dVar5 = (double)(longlong)local_a0;
        if (dVar5 < dVar19) {
          uVar12 = 7;
          uVar16 = 0xffffffff;
          goto LAB_1400436f8;
        }
        uVar16 = (ulonglong)(dVar19 < dVar5);
        if (dVar19 < dVar5) goto LAB_1400436f8;
        goto LAB_14004345c;
      }
      uVar12 = 7;
      if (local_a0 < dVar19) goto LAB_140043529;
      if (dVar19 < local_a0) goto LAB_1400436f8;
      if (uVar17 + 1 == (ulonglong)*(ushort *)(param_3 + 2)) break;
      uVar12 = 7;
LAB_140043490:
      uVar16 = (ulonglong)uVar12;
      uVar8 = (uint)(byte)(&DAT_1400ff5a0)[uVar16];
    }
    else {
      bVar1 = param_2[uVar13];
      uVar12 = (uint)bVar1;
      uVar16 = 1;
      if (9 < bVar1) goto LAB_1400436f8;
      if (bVar1 != 7) {
        if (bVar1 != 0) {
          switch(bVar1) {
          case 1:
            uVar9 = (ulonglong)(char)param_2[uVar18];
            break;
          case 2:
            uVar9 = (ulonglong)CONCAT11(param_2[uVar18],param_2[(ulonglong)uVar18 + 1]);
            break;
          case 3:
            uVar9 = (ulonglong)param_2[(ulonglong)uVar18 + 2] |
                    (ulonglong)param_2[(ulonglong)uVar18 + 1] << 8 |
                    (longlong)(char)param_2[uVar18] << 0x10;
            break;
          case 4:
            uVar9 = (ulonglong)param_2[(ulonglong)uVar18 + 3] |
                    (ulonglong)param_2[(ulonglong)uVar18 + 2] << 8 |
                    (longlong)(int)((uint)param_2[uVar18] << 0x18) |
                    (ulonglong)param_2[(ulonglong)uVar18 + 1] << 0x10;
            break;
          case 5:
            uVar8 = *(uint *)(param_2 + (ulonglong)uVar18 + 2);
            uVar9 = CONCAT44((int)CONCAT11(param_2[uVar18],param_2[(ulonglong)uVar18 + 1]),
                             uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 |
                             uVar8 << 0x18);
            break;
          case 6:
            uVar9 = *(ulonglong *)(param_2 + uVar18);
            uVar9 = uVar9 >> 0x38 | (uVar9 & 0xff000000000000) >> 0x28 |
                    (uVar9 & 0xff0000000000) >> 0x18 | (uVar9 & 0xff00000000) >> 8 |
                    (uVar9 & 0xff000000) << 8 | (uVar9 & 0xff0000) << 0x18 |
                    (uVar9 & 0xff00) << 0x28 | uVar9 << 0x38;
            break;
          default:
            uVar9 = (ulonglong)(uVar12 - 8);
          }
          if ((longlong)*pdVar15 <= (longlong)uVar9) {
            if ((longlong)*pdVar15 < (longlong)uVar9) goto LAB_1400436f8;
            goto LAB_14004345c;
          }
        }
LAB_140043529:
        uVar16 = 0xffffffff;
        goto LAB_1400436f8;
      }
      uVar7 = (uint)param_2[(ulonglong)uVar18 + 1] << 0x10 | (uint)param_2[uVar18] << 0x18;
      uVar16 = CONCAT44((ushort)(*(ushort *)(param_2 + (ulonglong)uVar18 + 2) << 8 |
                                *(ushort *)(param_2 + (ulonglong)uVar18 + 2) >> 8) | uVar7,
                        (uint)param_2[(ulonglong)uVar18 + 5] << 0x10 |
                        (uint)param_2[(ulonglong)uVar18 + 4] << 0x18);
      local_a0 = (double)(uVar16 | param_2[(ulonglong)uVar18 + 7] |
                         (ulonglong)param_2[(ulonglong)uVar18 + 6] << 8);
      local_98 = 8;
      if (((uVar16 & 0xfffffffffffff) != 0 || (ulonglong)param_2[(ulonglong)uVar18 + 7] != 0) ||
          (ulonglong)param_2[(ulonglong)uVar18 + 6] != 0) {
        local_98 = 1;
      }
      if ((~uVar7 & 0x7ff00000) != 0) {
        local_98 = 8;
      }
      uVar12 = 7;
      if ((double)(longlong)*pdVar15 < local_a0) {
        uVar16 = 1;
        goto LAB_1400436f8;
      }
      uVar16 = (ulonglong)-(uint)(local_a0 < (double)(longlong)*pdVar15);
LAB_14004344f:
      uVar8 = (uint)uVar16;
      uVar7 = local_44;
joined_r0x0001400434ed:
      if (uVar8 != 0) {
LAB_1400436f8:
        bVar20 = uVar12 == 0;
LAB_1400436fe:
        bVar1 = *(byte *)(*(longlong *)(*param_3 + 0x18) + (uVar17 & 0xffffffff));
        if (bVar1 == 0) {
          return uVar16;
        }
        if ((bVar1 & 2) != 0) {
          uVar11 = 1;
          if (!bVar20) {
            uVar11 = *(ushort *)(pdVar15 + 1) & 1;
          }
          if ((bVar1 & 1) == uVar11) {
            return uVar16;
          }
        }
        return (ulonglong)(uint)-(int)uVar16;
      }
LAB_14004345c:
      if (uVar17 + 1 == (ulonglong)*(ushort *)(param_3 + 2)) break;
      if (uVar12 < 0x80) goto LAB_140043490;
      uVar8 = uVar12 - 0xc >> 1;
      uVar16 = (ulonglong)uVar12;
    }
    do {
      uVar16 = uVar16 >> 7;
      uVar12 = (int)uVar13 + 1;
      uVar13 = (ulonglong)uVar12;
    } while (uVar16 != 0);
    if (uVar7 <= uVar12) break;
    uVar18 = uVar8 + uVar18;
    pdVar15 = pdVar15 + 7;
    uVar17 = uVar17 + 1;
  } while (uVar18 <= param_1);
  *(undefined1 *)((longlong)param_3 + 0x16) = 1;
  return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x12);
}

