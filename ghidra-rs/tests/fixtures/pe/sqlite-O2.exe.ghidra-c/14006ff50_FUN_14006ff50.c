
void FUN_14006ff50(ulonglong *param_1,longlong *param_2,longlong *param_3)

{
  bool bVar1;
  byte bVar2;
  ulonglong uVar3;
  byte *pbVar4;
  uint *puVar5;
  longlong lVar6;
  undefined8 *puVar7;
  uint uVar8;
  ulonglong uVar9;
  byte *pbVar10;
  longlong lVar11;
  longlong *plVar12;
  longlong *plVar13;
  ulonglong *puVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  uint *puVar18;
  byte bVar19;
  longlong lVar20;
  longlong *plVar21;
  
  plVar21 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar21 + 0xc5) == '\0') {
    uVar8 = *(uint *)((longlong)plVar21 + 0x2c);
    lVar11 = *(longlong *)(plVar21[4] + 0x18);
    *(undefined1 *)(plVar21 + 0xc) = *(undefined1 *)(lVar11 + 0x71);
    if (((*(byte *)(lVar11 + 0x72) & 1) == 0) &&
       (uVar15 = FUN_140043ae0(plVar21,0,param_1 + 1,(longlong *)0x0), uVar15 != 0)) {
LAB_140070071:
      *(uint *)(param_1 + 3) = uVar15;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return;
    }
    uVar9 = (ulonglong)(int)plVar21[5];
    if (1 < (longlong)uVar9) {
      lVar11 = uVar9 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar21[4] + lVar11) + 0x72) & 1) == 0) &&
           (uVar15 = FUN_140043ae0(plVar21,(ulonglong)((int)uVar9 - 1),param_1 + 1,(longlong *)0x0),
           uVar15 != 0)) goto LAB_140070071;
        lVar11 = lVar11 + -0x20;
        bVar1 = 2 < uVar9;
        uVar9 = uVar9 - 1;
      } while (bVar1);
    }
    if ((uVar8 & 1) == 0) {
      *(byte *)((longlong)plVar21 + 0x2c) = *(byte *)((longlong)plVar21 + 0x2c) & 0xfe;
    }
    if (*(char *)((longlong)plVar21 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar21 + 0x2c) = *(byte *)((longlong)plVar21 + 0x2c) | 0x10;
    }
  }
  if (param_2 == (longlong *)0x0) {
    uVar9 = *param_1;
    iVar16 = *(int *)(uVar9 + 0x28);
    if (iVar16 < 1) {
      return;
    }
    lVar11 = *(longlong *)(uVar9 + 0x20);
    iVar17 = 0;
    do {
      plVar21 = *(longlong **)(*(longlong *)(lVar11 + 0x18) + 0x10);
      if (plVar21 != (longlong *)0x0) {
        do {
          lVar6 = plVar21[2];
          if (*(char *)(lVar6 + 0x3f) != '\x01') {
            for (puVar7 = *(undefined8 **)(lVar6 + 0x10); puVar7 != (undefined8 *)0x0;
                puVar7 = (undefined8 *)puVar7[5]) {
              if (*(longlong *)(lVar6 + 0x60) == 0) {
                uVar8 = 0xffff8000;
              }
              else {
                plVar13 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
                uVar8 = 0xffffffff;
                do {
                  uVar8 = uVar8 + 1;
                  lVar20 = *plVar13;
                  plVar13 = plVar13 + 4;
                } while (lVar20 != *(longlong *)(lVar6 + 0x60));
              }
              puVar14 = (ulonglong *)param_1[0x14];
              if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
                puVar14 = param_1;
              }
              uVar15 = 1 << ((byte)uVar8 & 0x1f);
              if (((*(uint *)((longlong)puVar14 + 0x74) >> (uVar8 & 0x1f) & 1) == 0) &&
                 (*(uint *)((longlong)puVar14 + 0x74) = *(uint *)((longlong)puVar14 + 0x74) | uVar15
                 , uVar8 == 1)) {
                FUN_140020ab0((longlong *)puVar14);
              }
              *(uint *)(puVar14 + 0xe) = (uint)puVar14[0xe] | uVar15;
              FUN_14008a9b0(param_1,puVar7,-1);
            }
          }
          plVar21 = (longlong *)*plVar21;
        } while (plVar21 != (longlong *)0x0);
        iVar16 = *(int *)(uVar9 + 0x28);
      }
      iVar17 = iVar17 + 1;
      lVar11 = lVar11 + 0x20;
    } while (iVar17 < iVar16);
    return;
  }
  if ((param_3 == (longlong *)0x0) || (*param_3 == 0)) {
    puVar7 = (undefined8 *)*param_2;
    if (puVar7 == (undefined8 *)0x0) {
      return;
    }
    uVar9 = (ulonglong)*(uint *)(param_2 + 1);
    pbVar4 = (byte *)FUN_14001cfd0(*param_1,uVar9 + 1);
    if (pbVar4 == (byte *)0x0) {
      return;
    }
    FUN_1400d2d90((undefined8 *)pbVar4,puVar7,uVar9);
    pbVar4[uVar9] = 0;
    bVar19 = *pbVar4;
    if ((char)(&DAT_1400fd560)[bVar19] < '\0') {
      bVar2 = 0x5d;
      if (bVar19 != 0x5b) {
        bVar2 = bVar19;
      }
      iVar16 = 1;
      uVar9 = 0;
      do {
        bVar19 = pbVar4[iVar16];
        if (pbVar4[iVar16] == bVar2) {
          if (pbVar4[(longlong)iVar16 + 1] != bVar2) goto code_r0x000140070109;
          iVar16 = iVar16 + 1;
          bVar19 = bVar2;
        }
        pbVar4[uVar9] = bVar19;
        uVar9 = uVar9 + 1;
        iVar16 = iVar16 + 1;
      } while( true );
    }
    goto LAB_14007010f;
  }
  goto LAB_14006ff9a;
code_r0x000140070109:
  pbVar4[uVar9 & 0xffffffff] = 0;
LAB_14007010f:
  puVar18 = (uint *)(plVar21 + 0x4d);
  if (plVar21[0x4f] == 0) {
    puVar5 = (uint *)((longlong)plVar21 + 0x26c);
  }
  else {
    bVar19 = *pbVar4;
    if (bVar19 == 0) {
      uVar8 = 0;
    }
    else {
      uVar8 = 0;
      pbVar10 = pbVar4;
      do {
        pbVar10 = pbVar10 + 1;
        uVar8 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar8) * -0x61c8864f;
        bVar19 = *pbVar10;
      } while (bVar19 != 0);
    }
    puVar18 = (uint *)(plVar21[0x4f] + ((ulonglong)uVar8 % (ulonglong)*puVar18) * 0x10);
    puVar5 = puVar18;
  }
  uVar8 = *puVar5;
  puVar5 = (uint *)&DAT_14011eb38;
  if (uVar8 != 0) {
    puVar18 = puVar18 + 2;
LAB_140070381:
    puVar18 = *(uint **)puVar18;
    uVar8 = uVar8 - 1;
    lVar11 = 0;
    do {
      bVar19 = *(byte *)(*(longlong *)(puVar18 + 6) + lVar11);
      if (bVar19 == pbVar4[lVar11]) {
        if ((ulonglong)bVar19 == 0) {
          puVar5 = puVar18;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar19] != (&DAT_1400fd2b0)[pbVar4[lVar11]]) goto LAB_1400703b5;
      lVar11 = lVar11 + 1;
    } while( true );
  }
LAB_1400703be:
  if ((*(longlong *)(puVar5 + 4) != 0) &&
     (*(longlong *)(puVar5 + 4) + (ulonglong)*(byte *)(plVar21 + 0xc) * 0x28 != 0x28)) {
    uVar9 = *param_1;
    iVar16 = *(int *)(uVar9 + 0x28);
    if (0 < iVar16) {
      lVar11 = *(longlong *)(uVar9 + 0x20);
      iVar17 = 0;
      do {
        plVar13 = *(longlong **)(*(longlong *)(lVar11 + 0x18) + 0x10);
        if (plVar13 != (longlong *)0x0) {
          do {
            lVar6 = plVar13[2];
            if (*(char *)(lVar6 + 0x3f) != '\x01') {
              for (puVar7 = *(undefined8 **)(lVar6 + 0x10); puVar7 != (undefined8 *)0x0;
                  puVar7 = (undefined8 *)puVar7[5]) {
                if ((ulonglong)*(ushort *)(puVar7 + 0xc) != 0) {
                  uVar3 = 0;
                  do {
                    if (-1 < *(short *)(puVar7[1] + uVar3 * 2)) {
                      lVar20 = 0;
LAB_1400704df:
                      bVar19 = *(byte *)(*(longlong *)(puVar7[8] + uVar3 * 8) + lVar20);
                      if (bVar19 == pbVar4[lVar20]) {
                        if ((ulonglong)bVar19 != 0) goto LAB_1400704db;
                        if (*(longlong *)(lVar6 + 0x60) == 0) {
                          uVar8 = 0xffff8000;
                        }
                        else {
                          plVar12 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
                          uVar8 = 0xffffffff;
                          do {
                            uVar8 = uVar8 + 1;
                            lVar20 = *plVar12;
                            plVar12 = plVar12 + 4;
                          } while (lVar20 != *(longlong *)(lVar6 + 0x60));
                        }
                        puVar14 = (ulonglong *)param_1[0x14];
                        if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
                          puVar14 = param_1;
                        }
                        uVar15 = 1 << ((byte)uVar8 & 0x1f);
                        if (((*(uint *)((longlong)puVar14 + 0x74) >> (uVar8 & 0x1f) & 1) == 0) &&
                           (*(uint *)((longlong)puVar14 + 0x74) =
                                 *(uint *)((longlong)puVar14 + 0x74) | uVar15, uVar8 == 1)) {
                          FUN_140020ab0((longlong *)puVar14);
                        }
                        *(uint *)(puVar14 + 0xe) = (uint)puVar14[0xe] | uVar15;
                        FUN_14008a9b0(param_1,puVar7,-1);
                        break;
                      }
                      if ((&DAT_1400fd2b0)[bVar19] == (&DAT_1400fd2b0)[pbVar4[lVar20]])
                      goto LAB_1400704db;
                    }
                    uVar3 = uVar3 + 1;
                  } while (uVar3 != *(ushort *)(puVar7 + 0xc));
                }
              }
            }
            plVar13 = (longlong *)*plVar13;
          } while (plVar13 != (longlong *)0x0);
          iVar16 = *(int *)(uVar9 + 0x28);
        }
        iVar17 = iVar17 + 1;
        lVar11 = lVar11 + 0x20;
      } while (iVar17 < iVar16);
    }
    if (plVar21 != (longlong *)0x0) {
      if (plVar21[0x60] == 0) {
        if (pbVar4 < (byte *)plVar21[0x3e]) {
          if ((byte *)plVar21[0x3c] <= pbVar4) {
            *(longlong *)pbVar4 = plVar21[0x3b];
            plVar21[0x3b] = (longlong)pbVar4;
            return;
          }
          if ((byte *)plVar21[0x3d] <= pbVar4) {
            *(longlong *)pbVar4 = plVar21[0x39];
            plVar21[0x39] = (longlong)pbVar4;
            return;
          }
        }
        goto LAB_1400707bf;
      }
      goto LAB_140070784;
    }
    goto LAB_1400707bf;
  }
  if (plVar21 == (longlong *)0x0) {
LAB_14007073d:
    if (DAT_14011ca28 != 0) {
      iVar16 = (*DAT_14011ca60)(pbVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pbVar4);
  }
  else if (plVar21[0x60] == 0) {
    if ((byte *)plVar21[0x3e] <= pbVar4) goto LAB_14007073d;
    if (pbVar4 < (byte *)plVar21[0x3c]) {
      if (pbVar4 < (byte *)plVar21[0x3d]) goto LAB_14007073d;
      *(longlong *)pbVar4 = plVar21[0x39];
      plVar21[0x39] = (longlong)pbVar4;
    }
    else {
      *(longlong *)pbVar4 = plVar21[0x3b];
      plVar21[0x3b] = (longlong)pbVar4;
    }
  }
  else {
    FUN_14001cf80((longlong)plVar21,(ulonglong)pbVar4);
  }
LAB_14006ff9a:
  uVar9 = *param_1;
  if ((int)param_3[1] == 0) {
    uVar9 = (ulonglong)*(byte *)(uVar9 + 0xc4);
    param_3 = param_2;
  }
  else {
    if (*(char *)(uVar9 + 0xc5) != '\0') goto LAB_14006ffbc;
    uVar3 = FUN_140080e80(uVar9,param_2);
    uVar9 = uVar3 & 0xffffffff;
    if ((int)uVar3 < 0) {
      FUN_1400117e0((longlong *)param_1);
      return;
    }
  }
  puVar7 = (undefined8 *)*param_3;
  if (puVar7 == (undefined8 *)0x0) {
    return;
  }
  uVar3 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar4 = (byte *)FUN_14001cfd0((longlong)plVar21,uVar3 + 1);
  if (pbVar4 == (byte *)0x0) {
    return;
  }
  FUN_1400d2d90((undefined8 *)pbVar4,puVar7,uVar3);
  pbVar4[uVar3] = 0;
  bVar19 = *pbVar4;
  if ((char)(&DAT_1400fd560)[bVar19] < '\0') {
    bVar2 = 0x5d;
    if (bVar19 != 0x5b) {
      bVar2 = bVar19;
    }
    iVar16 = 1;
    uVar3 = 0;
    do {
      bVar19 = pbVar4[iVar16];
      if (pbVar4[iVar16] == bVar2) {
        if (pbVar4[(longlong)iVar16 + 1] != bVar2) goto LAB_140070607;
        iVar16 = iVar16 + 1;
        bVar19 = bVar2;
      }
      pbVar4[uVar3] = bVar19;
      uVar3 = uVar3 + 1;
      iVar16 = iVar16 + 1;
    } while( true );
  }
  goto LAB_14007060d;
LAB_1400703b5:
  if (uVar8 == 0) goto LAB_1400703be;
  goto LAB_140070381;
LAB_1400704db:
  lVar20 = lVar20 + 1;
  goto LAB_1400704df;
LAB_140070607:
  pbVar4[uVar3 & 0xffffffff] = 0;
LAB_14007060d:
  lVar11 = *(longlong *)(plVar21[4] + uVar9 * 0x20);
  lVar6 = FUN_14001a970((longlong)plVar21,pbVar4,lVar11);
  if (lVar6 != 0) {
    if ((*(char *)(lVar6 + 0x3f) != '\x01') &&
       (puVar7 = *(undefined8 **)(lVar6 + 0x10), puVar7 != (undefined8 *)0x0)) {
      do {
        if (*(longlong *)(lVar6 + 0x60) == 0) {
          uVar8 = 0xffff8000;
        }
        else {
          plVar13 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
          uVar8 = 0xffffffff;
          do {
            uVar8 = uVar8 + 1;
            lVar11 = *plVar13;
            plVar13 = plVar13 + 4;
          } while (lVar11 != *(longlong *)(lVar6 + 0x60));
        }
        puVar14 = (ulonglong *)param_1[0x14];
        if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
          puVar14 = param_1;
        }
        uVar15 = 1 << ((byte)uVar8 & 0x1f);
        if (((*(uint *)((longlong)puVar14 + 0x74) >> (uVar8 & 0x1f) & 1) == 0) &&
           (*(uint *)((longlong)puVar14 + 0x74) = *(uint *)((longlong)puVar14 + 0x74) | uVar15,
           uVar8 == 1)) {
          FUN_140020ab0((longlong *)puVar14);
        }
        *(uint *)(puVar14 + 0xe) = (uint)puVar14[0xe] | uVar15;
        FUN_14008a9b0(param_1,puVar7,-1);
        puVar7 = (undefined8 *)puVar7[5];
      } while (puVar7 != (undefined8 *)0x0);
      if (plVar21 == (longlong *)0x0) goto LAB_1400707bf;
    }
    if (plVar21[0x60] != 0) {
LAB_140070784:
      FUN_14001cf80((longlong)plVar21,(ulonglong)pbVar4);
      return;
    }
    if (pbVar4 < (byte *)plVar21[0x3e]) {
      if ((byte *)plVar21[0x3c] <= pbVar4) {
        *(longlong *)pbVar4 = plVar21[0x3b];
        plVar21[0x3b] = (longlong)pbVar4;
        return;
      }
      if ((byte *)plVar21[0x3d] <= pbVar4) {
        *(longlong *)pbVar4 = plVar21[0x39];
        plVar21[0x39] = (longlong)pbVar4;
        return;
      }
    }
LAB_1400707bf:
    if (DAT_14011ca28 != 0) {
      iVar16 = (*DAT_14011ca60)(pbVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0001400707f5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(pbVar4);
    return;
  }
  puVar7 = (undefined8 *)FUN_14004f0d0((longlong)plVar21,pbVar4,lVar11);
  if (plVar21[0x60] == 0) {
    if (pbVar4 < (byte *)plVar21[0x3e]) {
      if (pbVar4 < (byte *)plVar21[0x3c]) {
        if (pbVar4 < (byte *)plVar21[0x3d]) goto LAB_14007081f;
        *(longlong *)pbVar4 = plVar21[0x39];
        plVar21[0x39] = (longlong)pbVar4;
      }
      else {
        *(longlong *)pbVar4 = plVar21[0x3b];
        plVar21[0x3b] = (longlong)pbVar4;
      }
    }
    else {
LAB_14007081f:
      if (DAT_14011ca28 != 0) {
        iVar16 = (*DAT_14011ca60)(pbVar4);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pbVar4);
    }
  }
  else {
    FUN_14001cf80((longlong)plVar21,(ulonglong)pbVar4);
  }
  if (puVar7 != (undefined8 *)0x0) {
    FUN_140080d00((longlong *)param_1,0,(uint)uVar9);
    FUN_14008a9b0(param_1,puVar7,-1);
    return;
  }
LAB_14006ffbc:
  FUN_1400117e0((longlong *)param_1);
  return;
}

