
void FUN_14009bcf0(undefined8 *param_1,ushort param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  byte bVar3;
  char cVar4;
  short sVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined2 uVar8;
  ushort uVar9;
  short sVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  ulonglong *puVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  byte bVar18;
  short sVar19;
  uint uVar20;
  ulonglong *puVar21;
  short sVar22;
  int iVar23;
  ulonglong *puVar24;
  longlong lVar25;
  ushort *puVar26;
  int iVar27;
  short sVar28;
  ulonglong *puVar29;
  uint uVar30;
  short sVar31;
  int iVar32;
  ulonglong uVar33;
  ulonglong *puVar34;
  int iVar35;
  ulonglong uVar36;
  longlong *plVar37;
  ulonglong *puVar38;
  uint uVar39;
  short sVar40;
  bool bVar41;
  undefined1 (*local_a0) [16];
  ulonglong local_80;
  ulonglong local_50;
  uint local_44;
  
  plVar37 = (longlong *)*param_1;
  lVar6 = *plVar37;
  bVar3 = *(byte *)(param_1 + 8);
  uVar17 = (ulonglong)bVar3;
  uVar39 = 1;
  if (1 < bVar3) {
    uVar39 = (uint)(bVar3 != 2) * 5 + 5;
  }
  iVar14 = 0;
  if ((param_2 != 0) && ((int *)param_1[2] != (int *)0x0)) {
    iVar14 = *(int *)param_1[2];
  }
  puVar15 = FUN_14001cfd0(lVar6,(longlong)
                                (int)(((uint)bVar3 * 8 + 0x20) * uVar39 * 2 +
                                     (int)((longlong)iVar14 * 2)));
  if (puVar15 == (ulonglong *)0x0) {
    return;
  }
  uVar33 = (ulonglong)(uVar39 << 5);
  puVar21 = (ulonglong *)((longlong)puVar15 + uVar33);
  puVar2 = (undefined8 *)((longlong)puVar15 + uVar33 + 0x10);
  *puVar2 = 0;
  puVar2[1] = 0;
  *(undefined8 *)((longlong)puVar15 + uVar33) = 0;
  ((undefined8 *)((longlong)puVar15 + uVar33))[1] = 0;
  local_a0 = (undefined1 (*) [16])(uVar33 + (longlong)puVar21);
  uVar30 = uVar39 * 2 + 1;
  puVar24 = puVar15 + 3;
  do {
    *puVar24 = (ulonglong)local_a0;
    uVar30 = uVar30 - 1;
    local_a0 = (undefined1 (*) [16])(*local_a0 + (uint)bVar3 * 8);
    puVar24 = puVar24 + 4;
  } while (1 < uVar30);
  if (iVar14 == 0) {
    uVar30 = 0x30;
    if (*(uint *)(plVar37 + 0x17) < 0x30) {
      uVar30 = *(uint *)(plVar37 + 0x17);
    }
    uVar8 = (undefined2)uVar30;
    local_a0 = (undefined1 (*) [16])0x0;
  }
  else {
    FUN_1400d1de0(local_a0,0,(longlong)iVar14 * 2);
    uVar30 = 0x30;
    if (*(uint *)(plVar37 + 0x17) < 0x30) {
      uVar30 = *(uint *)(plVar37 + 0x17);
    }
    uVar8 = (undefined2)uVar30;
    *(byte *)((longlong)puVar21 + 0x16) = -(uVar17 != 0) | (byte)iVar14;
  }
  *(undefined2 *)(puVar21 + 2) = uVar8;
  uVar30 = (uint)bVar3;
  if (uVar17 != 0) {
    uVar20 = 2;
    if (2 < uVar39) {
      uVar20 = uVar39;
    }
    iVar27 = 0;
    local_80 = 0;
    sVar19 = 0;
    sVar10 = 0;
    uVar33 = 1;
    puVar24 = puVar15;
    do {
      puVar29 = puVar24;
      iVar32 = (int)uVar33;
      if (iVar32 < 1) {
        uVar33 = 0;
      }
      else {
        uVar33 = 0;
        iVar11 = 0;
        puVar24 = puVar21;
        do {
          puVar38 = (ulonglong *)param_1[0xb];
          while (puVar38 != (ulonglong *)0x0) {
            bVar18 = *(byte *)((longlong)puVar24 + 0x16);
            local_50 = 0;
            uVar16 = *puVar24;
            sVar5 = sVar19;
            if ((((*puVar38 & ~uVar16) == 0) && (uVar7 = puVar38[1], (uVar7 & uVar16) == 0)) &&
               ((sVar28 = (short)puVar24[2], (*(byte *)((longlong)puVar38 + 0x29) & 0x40) == 0 ||
                (2 < sVar28)))) {
              sVar40 = *(short *)((longlong)puVar38 + 0x12);
              sVar31 = *(short *)((longlong)puVar38 + 0x14) + sVar28;
              iVar12 = (int)sVar40;
              iVar23 = (int)sVar31;
              local_44 = (uint)uVar33;
              if (sVar40 < sVar31) {
                if (iVar12 + 0x31 < iVar23) {
                  sVar40 = sVar31;
                }
                else if (iVar12 + 0x1f < iVar23) {
                  sVar40 = sVar31 + 1;
                }
                else {
                  sVar40 = (ushort)(byte)(&DAT_140105ab0)[iVar23 - iVar12] + sVar31;
                }
              }
              else if (iVar12 <= iVar23 + 0x31) {
                if (iVar23 + 0x1f < iVar12) {
                  sVar40 = sVar40 + 1;
                }
                else {
                  sVar40 = (ushort)(byte)(&DAT_140105ab0)[iVar12 - iVar23] + sVar40;
                }
              }
              sVar31 = *(short *)((longlong)puVar24 + 0x14);
              iVar12 = (int)sVar40;
              iVar23 = (int)sVar31;
              if (sVar40 < sVar31) {
                if (iVar12 + 0x31 < iVar23) {
                  sVar40 = sVar31;
                }
                else if (iVar12 + 0x1f < iVar23) {
                  sVar40 = sVar31 + 1;
                }
                else {
                  sVar40 = (ushort)(byte)(&DAT_140105ab0)[iVar23 - iVar12] + sVar31;
                }
              }
              else if (iVar12 <= iVar23 + 0x31) {
                if (iVar23 + 0x1f < iVar12) {
                  sVar40 = sVar40 + 1;
                }
                else {
                  sVar40 = (ushort)(byte)(&DAT_140105ab0)[iVar12 - iVar23] + sVar40;
                }
              }
              sVar28 = sVar28 + *(short *)((longlong)puVar38 + 0x16);
              if ((char)bVar18 < '\0') {
                uVar36 = FUN_1400a8570(param_1,(ushort *)param_1[2],(longlong)puVar24,
                                       *(ushort *)((longlong)param_1 + 0x3c),(ushort)local_80,
                                       (longlong)puVar38,&local_50);
                uVar33 = (ulonglong)local_44;
                bVar18 = (byte)uVar36;
              }
              else {
                local_50 = puVar24[1];
              }
              iVar12 = iVar14 - (char)bVar18;
              if ((iVar12 == 0 || iVar14 < (char)bVar18) || (char)bVar18 < '\0') {
                sVar22 = sVar40 + -2;
                sVar31 = sVar40;
                uVar13 = (uint)uVar33;
              }
              else {
                sVar31 = *(short *)(*local_a0 + (ulonglong)bVar18 * 2);
                if (sVar31 == 0) {
                  uVar13 = (iVar12 * 100) / iVar14;
                  uVar33 = (ulonglong)(int)uVar13;
                  if (uVar13 < 8) {
                    sVar22 = -0x42;
                    if (1 < uVar13) {
                      sVar31 = 0x28;
                      uVar36 = uVar33;
                      do {
                        sVar31 = sVar31 + -10;
                        bVar41 = uVar36 < 4;
                        uVar36 = uVar36 * 2;
                      } while (bVar41);
                      goto LAB_14009c192;
                    }
                  }
                  else {
                    sVar31 = 0x28;
                    if (0xff < uVar13) {
                      sVar31 = 0x28;
                      uVar36 = uVar33;
                      do {
                        sVar31 = sVar31 + 0x28;
                        uVar33 = uVar36 >> 4;
                        bVar41 = 0xfff < uVar36;
                        uVar36 = uVar33;
                      } while (bVar41);
                    }
                    uVar36 = uVar33;
                    if (0xf < uVar33) {
                      do {
                        sVar31 = sVar31 + 10;
                        uVar36 = uVar33 >> 1;
                        bVar41 = 0x1f < uVar33;
                        uVar33 = uVar36;
                      } while (bVar41);
                    }
LAB_14009c192:
                    sVar22 = sVar31 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar36 & 7) * 2)
                             + -0x4c;
                  }
                  if (((*(ushort *)((longlong)param_1 + 0x3c) & 0x4000) == 0) ||
                     (uVar9 = *(ushort *)((longlong)param_1 + 0x3e),
                     (short)param_2 <= (short)*(ushort *)((longlong)param_1 + 0x3e))) {
                    uVar9 = param_2;
                    if ((*(ushort *)((longlong)param_1 + 0x3c) & 0x100) != 0) {
                      uVar9 = param_2 - 10;
                    }
                    if ((short)param_2 < 0xb) {
                      uVar9 = param_2;
                    }
                  }
                  if ((short)uVar9 < 0xb) {
                    sVar31 = 0;
                  }
                  else {
                    uVar33 = (ulonglong)(uint)uVar9;
                    sVar31 = 0x28;
                    if (0xff < uVar9) {
                      sVar31 = 0x28;
                      uVar36 = uVar33;
                      do {
                        sVar31 = sVar31 + 0x28;
                        uVar33 = uVar36 >> 4;
                        bVar41 = 0xfff < uVar36;
                        uVar36 = uVar33;
                      } while (bVar41);
                    }
                    uVar36 = uVar33;
                    if (0xf < uVar33) {
                      do {
                        sVar31 = sVar31 + 10;
                        uVar33 = uVar36 >> 1;
                        bVar41 = 0x1f < uVar36;
                        uVar36 = uVar33;
                      } while (bVar41);
                    }
                    sVar31 = sVar31 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar33 & 7) * 2)
                             + -0x2b;
                  }
                  sVar31 = sVar31 + sVar22 + param_2 + 0x10;
                  *(short *)(*local_a0 + (ulonglong)bVar18 * 2) = sVar31;
                }
                iVar23 = (int)sVar40;
                iVar12 = (int)sVar31;
                if (sVar40 < sVar31) {
                  if (iVar12 <= iVar23 + 0x31) {
                    if (iVar23 + 0x1f < iVar12) {
                      sVar31 = sVar31 + 1;
                    }
                    else {
                      sVar31 = (ushort)(byte)(&DAT_140105ab0)[iVar12 - iVar23] + sVar31;
                    }
                  }
                }
                else {
                  sVar31 = sVar40;
                  if (iVar23 <= iVar12 + 0x31) {
                    if (iVar12 + 0x1f < iVar23) {
                      sVar31 = sVar40 + 1;
                    }
                    else {
                      sVar31 = (ushort)(byte)(&DAT_140105ab0)[iVar23 - iVar12] + sVar40;
                    }
                  }
                }
                uVar33 = (ulonglong)local_44;
                sVar31 = sVar31 + 5;
                sVar22 = sVar40;
                uVar13 = local_44;
              }
              if (0 < (int)uVar13) {
                uVar36 = uVar33;
                puVar34 = puVar29;
                do {
                  if ((*puVar34 == (uVar7 | uVar16)) &&
                     (-1 < (char)(*(byte *)((longlong)puVar34 + 0x16) ^ bVar18))) {
                    if ((*(short *)((longlong)puVar34 + 0x12) < sVar31) ||
                       ((*(short *)((longlong)puVar34 + 0x12) == sVar31 &&
                        (((short)puVar34[2] < sVar28 ||
                         (((short)puVar34[2] == sVar28 &&
                          (*(short *)((longlong)puVar34 + 0x14) <= sVar22))))))))
                    goto LAB_14009bf30;
                    goto LAB_14009c359;
                  }
                  puVar34 = puVar34 + 4;
                  uVar13 = (int)uVar36 - 1;
                  uVar36 = (ulonglong)uVar13;
                } while (uVar13 != 0);
              }
              iVar23 = (int)uVar33;
              iVar12 = iVar23;
              if (((int)uVar39 <= iVar23) &&
                 ((sVar19 < sVar31 || ((iVar12 = iVar27, sVar31 == sVar19 && (sVar10 <= sVar22))))))
              goto LAB_14009bf30;
              uVar33 = (ulonglong)(iVar23 + (uint)(iVar23 < (int)uVar39));
              puVar34 = puVar29 + (longlong)iVar12 * 4;
LAB_14009c359:
              *puVar34 = puVar38[1] | *puVar24;
              puVar34[1] = local_50;
              *(short *)(puVar34 + 2) = sVar28;
              *(short *)((longlong)puVar34 + 0x12) = sVar31;
              *(short *)((longlong)puVar34 + 0x14) = sVar22;
              *(byte *)((longlong)puVar34 + 0x16) = bVar18;
              FUN_1400d2d90((undefined8 *)puVar34[3],(undefined8 *)puVar24[3],local_80 * 8);
              *(ulonglong **)(puVar34[3] + local_80 * 8) = puVar38;
              if ((int)uVar33 < (int)uVar39) goto LAB_14009bf30;
              iVar27 = 0;
              sVar10 = (short)puVar29[2];
              sVar19 = *(short *)((longlong)puVar29 + 0x12);
              if (bVar3 < 2) {
                puVar38 = (ulonglong *)puVar38[8];
              }
              else {
                puVar34 = puVar29;
                if (uVar20 == 2) {
                  iVar12 = 0;
                  iVar27 = 1;
                  sVar28 = sVar10;
LAB_14009c4aa:
                  sVar5 = *(short *)((longlong)puVar34 + 0x32);
                  if (sVar19 < sVar5) {
                    sVar10 = *(short *)((longlong)puVar34 + 0x34);
                    goto LAB_14009bf30;
                  }
                  if (sVar5 == sVar19) {
                    sVar10 = *(short *)((longlong)puVar34 + 0x34);
                    if (sVar28 < sVar10) goto LAB_14009bf30;
                  }
                }
                else {
                  iVar12 = 0;
                  iVar23 = 1;
                  do {
                    sVar5 = *(short *)((longlong)puVar34 + 0x32);
                    if (sVar19 < sVar5) {
                      sVar28 = *(short *)((longlong)puVar34 + 0x34);
LAB_14009c456:
                      iVar12 = iVar23;
                      sVar10 = sVar28;
                      sVar19 = sVar5;
                    }
                    else if ((sVar5 == sVar19) &&
                            (sVar28 = *(short *)((longlong)puVar34 + 0x34), sVar10 < sVar28))
                    goto LAB_14009c456;
                    sVar5 = *(short *)((longlong)puVar34 + 0x52);
                    if (sVar19 < sVar5) {
                      sVar28 = *(short *)((longlong)puVar34 + 0x54);
LAB_14009c425:
                      iVar12 = iVar23 + 1;
                      sVar10 = sVar28;
                      sVar19 = sVar5;
                    }
                    else if (sVar5 == sVar19) {
                      sVar28 = *(short *)((longlong)puVar34 + 0x54);
                      if (sVar10 < sVar28) goto LAB_14009c425;
                    }
                    puVar34 = puVar34 + 8;
                    iVar27 = iVar23 + 2;
                    iVar35 = iVar23 - (uVar20 - 1 & 0xfffffffe);
                    iVar23 = iVar27;
                  } while (iVar35 != -1);
                  sVar28 = sVar10;
                  if ((uVar20 - 1 & 1) != 0) goto LAB_14009c4aa;
                }
                sVar10 = sVar28;
                iVar27 = iVar12;
                puVar38 = (ulonglong *)puVar38[8];
              }
            }
            else {
LAB_14009bf30:
              sVar19 = sVar5;
              puVar38 = (ulonglong *)puVar38[8];
            }
          }
          iVar11 = iVar11 + 1;
          puVar24 = puVar24 + 4;
        } while (iVar11 != iVar32);
      }
      local_80 = local_80 + 1;
      iVar32 = (int)uVar33;
      puVar24 = puVar21;
      puVar21 = puVar29;
    } while (local_80 != uVar17);
    if (iVar32 == 0) {
      FUN_1400117e0(plVar37);
      if (lVar6 != 0) {
        if (*(longlong *)(lVar6 + 0x300) != 0) goto LAB_14009c8fc;
        if (puVar15 < *(ulonglong **)(lVar6 + 0x1f0)) {
          if (*(ulonglong **)(lVar6 + 0x1e0) <= puVar15) {
            *puVar15 = *(ulonglong *)(lVar6 + 0x1d8);
            *(ulonglong **)(lVar6 + 0x1d8) = puVar15;
            return;
          }
          if (*(ulonglong **)(lVar6 + 0x1e8) <= puVar15) {
            *puVar15 = *(ulonglong *)(lVar6 + 0x1c8);
            *(ulonglong **)(lVar6 + 0x1c8) = puVar15;
            return;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar14 = (*DAT_14011ca60)(puVar15);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      goto LAB_14009c9a3;
    }
    if (1 < iVar32) {
      uVar16 = (ulonglong)((uint)(uVar33 - 1) & 3);
      lVar25 = 1;
      if (2 < iVar32 - 2U) {
        puVar24 = puVar29;
        do {
          puVar38 = puVar21;
          if (*(short *)((longlong)puVar24 + 0x32) < *(short *)((longlong)puVar21 + 0x12)) {
            puVar38 = puVar24 + 4;
          }
          if (*(short *)((longlong)puVar24 + 0x52) < *(short *)((longlong)puVar38 + 0x12)) {
            puVar38 = puVar24 + 8;
          }
          if (*(short *)((longlong)puVar24 + 0x72) < *(short *)((longlong)puVar38 + 0x12)) {
            puVar38 = puVar24 + 0xc;
          }
          puVar21 = puVar24 + 0x10;
          if (*(short *)((longlong)puVar38 + 0x12) <= *(short *)((longlong)puVar24 + 0x92)) {
            puVar21 = puVar38;
          }
          lVar1 = lVar25 - (uVar33 - 1 & 0xfffffffffffffffc);
          lVar25 = lVar25 + 4;
          puVar24 = puVar24 + 0x10;
        } while (lVar1 != -3);
        if (uVar16 == 0) goto LAB_14009c625;
      }
      puVar29 = puVar29 + lVar25 * 4;
      do {
        puVar24 = puVar29;
        if (*(short *)((longlong)puVar21 + 0x12) <= *(short *)((longlong)puVar29 + 0x12)) {
          puVar24 = puVar21;
        }
        puVar21 = puVar24;
        puVar29 = puVar29 + 4;
        uVar16 = uVar16 - 1;
      } while (uVar16 != 0);
    }
LAB_14009c625:
    uVar33 = puVar21[3];
    lVar25 = param_1[1];
    if (uVar30 == 1) {
      uVar16 = 0;
    }
    else {
      plVar37 = param_1 + 0x82;
      uVar16 = 0;
      do {
        lVar1 = *(longlong *)(uVar33 + uVar16 * 8);
        plVar37[-0xc] = lVar1;
        bVar18 = *(byte *)(lVar1 + 0x10);
        *(byte *)((longlong)plVar37 + -0x7c) = bVar18;
        *(undefined4 *)((longlong)plVar37 + -0xac) =
             *(undefined4 *)(lVar25 + 0x4c + (ulonglong)bVar18 * 0x70);
        lVar1 = *(longlong *)(uVar33 + 8 + uVar16 * 8);
        *plVar37 = lVar1;
        bVar18 = *(byte *)(lVar1 + 0x10);
        *(byte *)((longlong)plVar37 + -0x1c) = bVar18;
        *(undefined4 *)((longlong)plVar37 + -0x4c) =
             *(undefined4 *)(lVar25 + 0x4c + (ulonglong)bVar18 * 0x70);
        uVar16 = uVar16 + 2;
        plVar37 = plVar37 + 0x18;
      } while ((uVar30 & 0xfffffffe) != uVar16);
      if ((bVar3 & 1) == 0) goto LAB_14009c6d3;
    }
    lVar1 = *(longlong *)(uVar33 + uVar16 * 8);
    param_1[uVar16 * 0xc + 0x76] = lVar1;
    bVar18 = *(byte *)(lVar1 + 0x10);
    *(byte *)((longlong)param_1 + uVar16 * 0x60 + 0x394) = bVar18;
    *(undefined4 *)((longlong)param_1 + uVar16 * 0x60 + 0x364) =
         *(undefined4 *)(lVar25 + 0x4c + (ulonglong)bVar18 * 0x70);
  }
LAB_14009c6d3:
  if (((((*(ushort *)((longlong)param_1 + 0x3c) & 0x180) == 0x100) && (param_2 != 0)) &&
      (*(char *)((longlong)param_1 + 0x43) == '\0')) &&
     (uVar33 = FUN_1400a8570(param_1,(ushort *)param_1[3],(longlong)puVar21,0x80,bVar3 - 1,
                             *(longlong *)((puVar21[3] - 8) + uVar17 * 8),&local_50),
     *(int *)param_1[3] == (int)(char)uVar33)) {
    *(undefined1 *)((longlong)param_1 + 0x43) = 2;
  }
  uVar39 = *(uint *)((longlong)param_1 + 0x44);
  *(uint *)((longlong)param_1 + 0x44) = uVar39 & 0xfffffffb;
  puVar26 = (ushort *)param_1[2];
  if (puVar26 != (ushort *)0x0) {
    uVar9 = *(ushort *)((longlong)param_1 + 0x3c);
    cVar4 = *(char *)((longlong)puVar21 + 0x16);
    if ((char)uVar9 < '\0') {
      if (*(int *)puVar26 == (int)cVar4) {
        *(undefined1 *)((longlong)param_1 + 0x43) = 2;
      }
    }
    else {
      *(char *)((longlong)param_1 + 0x41) = cVar4;
      param_1[0xd] = puVar21[1];
      if (cVar4 < '\x01') {
        *(undefined1 *)((longlong)param_1 + 0x41) = 0;
        if (uVar17 != 0) {
          lVar25 = *(longlong *)(puVar21[3] + (ulonglong)(uVar30 - 1) * 8);
          uVar39 = *(uint *)(lVar25 + 0x28);
          if ((~uVar39 & 0x104) != 0 && (uVar39 >> 0xc & 1) == 0) {
            local_50 = 0;
            uVar33 = FUN_1400a8570(param_1,puVar26,(longlong)puVar21,0x800,(ushort)(uVar30 - 1),
                                   lVar25,&local_50);
            puVar26 = (ushort *)param_1[2];
            if (*(int *)puVar26 == (int)(char)uVar33) {
              *(byte *)((longlong)param_1 + 0x44) = *(byte *)((longlong)param_1 + 0x44) | 4;
              param_1[0xd] = local_50;
            }
            uVar9 = *(ushort *)((longlong)param_1 + 0x3c);
          }
        }
      }
      else if (((uVar9 & 3) != 0 && uVar17 != 0) && cVar4 == '\x01') {
        *(uint *)((longlong)param_1 + 0x44) = uVar39 | 4;
      }
    }
    if ((((uVar9 & 0x200) != 0) && (uVar17 != 0)) &&
       (*(int *)puVar26 == (int)*(char *)((longlong)param_1 + 0x41))) {
      local_50 = 0;
      uVar17 = FUN_1400a8570(param_1,puVar26,(longlong)puVar21,0,(ushort)(uVar30 - 1),
                             *(longlong *)(puVar21[3] + (ulonglong)(uVar30 - 1) * 8),&local_50);
      if (*(int *)param_1[2] == (int)(char)uVar17) {
        *(byte *)((longlong)param_1 + 0x44) = *(byte *)((longlong)param_1 + 0x44) | 8;
        param_1[0xd] = local_50;
      }
    }
  }
  *(short *)(param_1 + 9) = (short)puVar21[2];
  if (lVar6 != 0) {
    if (*(longlong *)(lVar6 + 0x300) != 0) {
LAB_14009c8fc:
      FUN_14001cf80(lVar6,(ulonglong)puVar15);
      return;
    }
    if (puVar15 < *(ulonglong **)(lVar6 + 0x1f0)) {
      if (*(ulonglong **)(lVar6 + 0x1e0) <= puVar15) {
        *puVar15 = *(ulonglong *)(lVar6 + 0x1d8);
        *(ulonglong **)(lVar6 + 0x1d8) = puVar15;
        return;
      }
      if (*(ulonglong **)(lVar6 + 0x1e8) <= puVar15) {
        *puVar15 = *(ulonglong *)(lVar6 + 0x1c8);
        *(ulonglong **)(lVar6 + 0x1c8) = puVar15;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar14 = (*DAT_14011ca60)(puVar15);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
LAB_14009c9a3:
                    /* WARNING: Could not recover jumptable at 0x00014009c9b6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar15);
  return;
}

