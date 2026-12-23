
/* WARNING: Type propagation algorithm not settling */

void FUN_1400c8830(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  double *pdVar4;
  undefined8 *puVar5;
  int *piVar6;
  bool bVar7;
  double dVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  ulonglong *puVar12;
  byte *pbVar13;
  double dVar14;
  longlong lVar15;
  longlong *plVar16;
  ulonglong uVar17;
  longlong *plVar18;
  undefined8 uVar19;
  longlong lVar20;
  ulonglong *******pppppppuVar21;
  int iVar22;
  ulonglong uVar23;
  char *pcVar24;
  ulonglong *******pppppppuVar25;
  ulonglong *******pppppppuVar26;
  longlong lVar27;
  ulonglong *puVar28;
  ulonglong ******ppppppuVar29;
  longlong lVar30;
  ulonglong *puVar31;
  longlong lVar32;
  longlong lVar33;
  undefined *local_288;
  longlong local_280;
  uint local_270;
  longlong *local_1e0;
  longlong *local_150;
  longlong local_148;
  longlong local_140;
  ulonglong *******local_100;
  ulonglong local_f8;
  ulonglong *local_f0;
  undefined **local_e8;
  code *local_e0;
  code *local_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  ulonglong *******local_c0;
  double local_b8;
  ulonglong *local_b0;
  longlong *local_a8;
  undefined8 *local_a0;
  ulonglong *local_98;
  double local_90;
  ulonglong *******local_88;
  int iStack_80;
  uint uStack_7c;
  longlong *local_78;
  undefined8 uStack_70;
  ulonglong *******local_60;
  
  puVar28 = *(ulonglong **)(*param_1 + 0x28);
  puVar12 = (ulonglong *)*param_3;
  if (puVar12 == (ulonglong *)0x0) {
LAB_1400c8892:
    puVar12 = (ulonglong *)0x0;
  }
  else if (((~(uint)puVar12[1] & 0x202) == 0) && (*(char *)((longlong)puVar12 + 10) == '\x01')) {
    puVar12 = (ulonglong *)puVar12[2];
  }
  else {
    if (((uint)puVar12[1] & 1) != 0) goto LAB_1400c8892;
    puVar12 = (ulonglong *)FUN_140033110(puVar12,1);
  }
  puVar31 = (ulonglong *)param_3[3];
  if (puVar31 == (ulonglong *)0x0) {
LAB_1400c88cd:
    local_60 = (ulonglong *******)0x0;
  }
  else if (((~(uint)puVar31[1] & 0x202) == 0) && (*(char *)((longlong)puVar31 + 10) == '\x01')) {
    local_60 = (ulonglong *******)puVar31[2];
  }
  else {
    if (((uint)puVar31[1] & 1) != 0) goto LAB_1400c88cd;
    local_60 = (ulonglong *******)FUN_140033110(puVar31,1);
  }
  puVar31 = (ulonglong *)param_3[4];
  if (puVar31 == (ulonglong *)0x0) {
LAB_1400c890c:
    pbVar13 = (byte *)0x0;
  }
  else if (((~(uint)puVar31[1] & 0x202) == 0) && (*(char *)((longlong)puVar31 + 10) == '\x01')) {
    pbVar13 = (byte *)puVar31[2];
  }
  else {
    if (((uint)puVar31[1] & 1) != 0) goto LAB_1400c890c;
    pbVar13 = (byte *)FUN_140033110(puVar31,1);
  }
  pdVar4 = (double *)param_3[5];
  dVar14 = pdVar4[1];
  if (((ulonglong)dVar14 & 0x24) == 0) {
    if (((ulonglong)dVar14 & 8) == 0) {
      if ((((ulonglong)dVar14 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        dVar14 = 0.0;
      }
      else {
        dVar14 = (double)FUN_140034180((longlong)pdVar4);
      }
    }
    else {
      dVar14 = (double)FUN_140034140(*pdVar4);
    }
  }
  else {
    dVar14 = *pdVar4;
  }
  puVar31 = (ulonglong *)param_3[6];
  if (puVar31 == (ulonglong *)0x0) {
LAB_1400c8985:
    local_98 = (ulonglong *)0x0;
  }
  else if (((~(uint)puVar31[1] & 0x202) == 0) && (*(char *)((longlong)puVar31 + 10) == '\x01')) {
    local_98 = (ulonglong *)puVar31[2];
  }
  else {
    if (((uint)puVar31[1] & 1) != 0) goto LAB_1400c8985;
    local_98 = (ulonglong *)FUN_140033110(puVar31,1);
  }
  pdVar4 = (double *)param_3[7];
  dVar8 = pdVar4[1];
  if (((ulonglong)dVar8 & 0x24) == 0) {
    if (((ulonglong)dVar8 & 8) == 0) {
      if ((((ulonglong)dVar8 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        local_90 = 0.0;
      }
      else {
        local_90 = (double)FUN_140034180((longlong)pdVar4);
      }
    }
    else {
      local_90 = (double)FUN_140034140(*pdVar4);
    }
  }
  else {
    local_90 = *pdVar4;
  }
  pdVar4 = (double *)param_3[8];
  dVar8 = pdVar4[1];
  if (((ulonglong)dVar8 & 0x24) == 0) {
    if (((ulonglong)dVar8 & 8) == 0) {
      if ((((ulonglong)dVar8 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        iVar10 = 0;
      }
      else {
        lVar15 = FUN_140034180((longlong)pdVar4);
        iVar10 = (int)lVar15;
      }
    }
    else {
      lVar15 = FUN_140034140(*pdVar4);
      iVar10 = (int)lVar15;
    }
  }
  else {
    iVar10 = SUB84(*pdVar4,0);
  }
  if (puVar12 == (ulonglong *)0x0) {
    return;
  }
  if (pbVar13 == (byte *)0x0) {
    return;
  }
  if (local_98 == (ulonglong *)0x0) {
    return;
  }
  if (SUB84(dVar14,0) < 0) {
    return;
  }
  local_f8 = puVar28[0x3f];
  uVar11 = (uint)puVar28[5];
  if (0 < (int)uVar11) {
    uVar17 = puVar28[4];
    if (uVar11 == 1) {
      uVar23 = 0;
    }
    else {
      plVar16 = (longlong *)(uVar17 + 0x28);
      uVar23 = 0;
      do {
        puVar5 = (undefined8 *)plVar16[-4];
        if (puVar5 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar5[1] + 8) = *puVar5;
        }
        puVar5 = (undefined8 *)*plVar16;
        if (puVar5 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar5[1] + 8) = *puVar5;
        }
        uVar23 = uVar23 + 2;
        plVar16 = plVar16 + 8;
      } while ((uVar11 & 0x7ffffffe) != uVar23);
      if ((uVar11 & 1) == 0) goto LAB_1400c8ae4;
    }
    puVar5 = *(undefined8 **)(uVar17 + 8 + uVar23 * 0x20);
    if (puVar5 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar5[1] + 8) = *puVar5;
    }
  }
LAB_1400c8ae4:
  local_b8 = dVar14;
  plVar16 = (longlong *)FUN_14001a970((longlong)puVar28,pbVar13,(longlong)local_60);
  if ((plVar16 == (longlong *)0x0) ||
     (uVar11 = SUB84(local_b8,0), (int)*(short *)((longlong)plVar16 + 0x36) <= (int)uVar11)) {
    return;
  }
  lVar15 = *(longlong *)(plVar16[1] + (ulonglong)(uVar11 & 0x7fffffff) * 0x18);
  local_78 = (longlong *)0x0;
  uStack_70 = 0;
  local_88 = (ulonglong *******)0x0;
  uStack_7c = 0xffffffff;
  if (uVar11 != (int)*(short *)((longlong)plVar16 + 0x34)) {
    uStack_7c = uVar11;
  }
  iStack_80 = 0;
  puVar28[0x3f] = 0;
  pcVar24 = (char *)local_60;
  puVar31 = puVar12;
  local_b0 = puVar28;
  local_a8 = param_1;
  local_a0 = param_3;
  uVar9 = FUN_1400caa60(&local_288,(longlong)local_60,(undefined *)puVar28,(byte *)puVar12,iVar10);
  local_d0 = 0;
  uStack_c8 = 0;
  local_e0 = FUN_1400cac30;
  local_d8 = FUN_1400cad10;
  local_c0 = (ulonglong *******)&local_88;
  local_e8 = &local_288;
  local_78 = plVar16;
  if (uVar9 == 0) {
    local_f0 = puVar12;
    if (local_150 == (longlong *)0x0) {
      if (local_148 == 0) {
        uVar17 = FUN_1400cad40((ulonglong *)&local_288);
        uVar9 = (uint)uVar17;
        if (uVar9 != 0) goto LAB_1400c8bd3;
        lVar27 = *(longlong *)(local_140 + 0x38);
        if (lVar27 != 0) {
          do {
            if ((*(byte **)(lVar27 + 0x18) != (byte *)0x0) &&
               (plVar18 = (longlong *)
                          FUN_140011020((longlong *)&local_288,0,*(byte **)(lVar27 + 0x18),
                                        (longlong)local_60), plVar18 == plVar16)) {
              if (*(longlong *)(lVar27 + 0x40) != 0) {
                FUN_1400cb250((longlong)&local_288,(longlong *)&local_88,
                              *(int **)(*(longlong *)(lVar27 + 0x40) + 0x10),lVar15);
              }
              plVar18 = *(longlong **)(lVar27 + 0x38);
              if ((plVar18 != (longlong *)0x0) && (lVar33 = plVar18[1], 0 < (longlong)(int)lVar33))
              {
                lVar20 = *plVar18;
                lVar30 = 0;
                pppppppuVar21 = local_88;
                iVar10 = iStack_80;
LAB_1400c9026:
                if (lVar15 != 0) {
                  ppppppuVar29 = *(ulonglong *******)(lVar20 + lVar30 * 0x10);
                  if (ppppppuVar29 != (ulonglong ******)0x0) {
                    lVar32 = 0;
                    do {
                      bVar1 = *(byte *)((longlong)ppppppuVar29 + lVar32);
                      if (bVar1 == *(byte *)(lVar15 + lVar32)) {
                        if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9063;
                      }
                      else if ((&DAT_1400fd2b0)[bVar1] !=
                               (&DAT_1400fd2b0)[*(byte *)(lVar15 + lVar32)]) break;
                      lVar32 = lVar32 + 1;
                    } while( true );
                  }
                }
                goto LAB_1400c901d;
              }
LAB_1400c9096:
              piVar6 = *(int **)(lVar27 + 0x30);
              if ((piVar6 != (int *)0x0) && (iVar10 = *piVar6, 0 < (longlong)iVar10)) {
                lVar33 = 0;
                pppppppuVar21 = local_88;
                iVar22 = iStack_80;
LAB_1400c90f4:
                if (lVar15 != 0) {
                  if ((piVar6[lVar33 * 8 + 7] & 3U) == 0) {
                    ppppppuVar29 = *(ulonglong *******)(piVar6 + lVar33 * 8 + 4);
                    if (ppppppuVar29 != (ulonglong ******)0x0) {
                      lVar20 = 0;
                      do {
                        bVar1 = *(byte *)((longlong)ppppppuVar29 + lVar20);
                        if (bVar1 == *(byte *)(lVar15 + lVar20)) {
                          if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9143;
                        }
                        else if ((&DAT_1400fd2b0)[bVar1] !=
                                 (&DAT_1400fd2b0)[*(byte *)(lVar15 + lVar20)]) break;
                        lVar20 = lVar20 + 1;
                      } while( true );
                    }
                  }
                }
                goto LAB_1400c90e7;
              }
            }
LAB_1400c8f7f:
            lVar27 = *(longlong *)(lVar27 + 0x50);
          } while (lVar27 != 0);
        }
        if (local_1e0 == plVar16) {
          FUN_1400cb330((longlong)&local_288,(longlong *)&local_88,*(longlong **)(local_140 + 0x20),
                        lVar15);
        }
        FUN_1400cb410((longlong *)&local_e8,local_140);
      }
      else {
        FUN_14007c460((longlong)&local_e8,*(int **)(local_148 + 0x50));
        if (*(longlong *)(local_148 + 0x48) != 0) {
          FUN_14007c080((longlong)&local_e8,*(longlong *)(local_148 + 0x48));
        }
      }
    }
    else {
      if (*(char *)((longlong)local_150 + 0x3f) == '\0') {
        if (*local_150 != 0) {
          lVar27 = 0;
          do {
            bVar1 = pbVar13[lVar27];
            bVar2 = *(byte *)(*local_150 + lVar27);
            if (bVar1 == bVar2) {
              if ((ulonglong)bVar1 == 0) goto code_r0x0001400c8d04;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
            lVar27 = lVar27 + 1;
          } while( true );
        }
        local_78 = local_150;
        bVar7 = false;
        plVar16 = local_150;
        goto LAB_1400c8d6d;
      }
      if (*(char *)((longlong)local_150 + 0x3f) == '\x02') {
        pppppppuVar21 = (ulonglong *******)local_150[8];
        *(uint *)((longlong)pppppppuVar21 + 4) = *(uint *)((longlong)pppppppuVar21 + 4) & 0xffdfffff
        ;
        local_270 = 0;
        puVar28 = (ulonglong *)0x0;
        pcVar24 = (char *)pppppppuVar21;
        FUN_140086490((longlong *)&local_288,(longlong)pppppppuVar21,0);
        uVar9 = 7;
        if (*(char *)((longlong)local_b0 + 99) == '\0') {
          uVar9 = local_270;
        }
        plVar16 = local_a8;
        if (uVar9 != 0) goto LAB_1400c91fa;
        FUN_14007c190((longlong *)&local_e8,(longlong)pppppppuVar21);
      }
    }
    goto LAB_1400c91b1;
  }
LAB_1400c8bd3:
  plVar16 = local_a8;
  goto LAB_1400c91fa;
code_r0x0001400c9063:
  if (local_100 != (ulonglong *******)0x0) {
    pppppppuVar26 = (ulonglong *******)&local_100;
    pppppppuVar25 = local_100;
    if (*local_100 != ppppppuVar29) {
      do {
        pppppppuVar26 = pppppppuVar25;
        pppppppuVar25 = (ulonglong *******)pppppppuVar26[3];
        if (pppppppuVar25 == (ulonglong *******)0x0) goto LAB_1400c901d;
      } while (*pppppppuVar25 != ppppppuVar29);
      pppppppuVar26 = pppppppuVar26 + 3;
    }
    *pppppppuVar26 = pppppppuVar25[3];
    pppppppuVar25[3] = (ulonglong ******)pppppppuVar21;
    iStack_80 = iVar10 + 1;
    pppppppuVar21 = pppppppuVar25;
    local_88 = pppppppuVar25;
    iVar10 = iStack_80;
  }
LAB_1400c901d:
  lVar30 = lVar30 + 1;
  if (lVar30 == (int)lVar33) goto LAB_1400c9096;
  goto LAB_1400c9026;
code_r0x0001400c9143:
  if (local_100 != (ulonglong *******)0x0) {
    pppppppuVar26 = (ulonglong *******)&local_100;
    pppppppuVar25 = local_100;
    if (*local_100 != ppppppuVar29) {
      do {
        pppppppuVar26 = pppppppuVar25;
        pppppppuVar25 = (ulonglong *******)pppppppuVar26[3];
        if (pppppppuVar25 == (ulonglong *******)0x0) goto LAB_1400c90e7;
      } while (*pppppppuVar25 != ppppppuVar29);
      pppppppuVar26 = pppppppuVar26 + 3;
    }
    *pppppppuVar26 = pppppppuVar25[3];
    pppppppuVar25[3] = (ulonglong ******)pppppppuVar21;
    iStack_80 = iVar22 + 1;
    pppppppuVar21 = pppppppuVar25;
    local_88 = pppppppuVar25;
    iVar22 = iStack_80;
  }
LAB_1400c90e7:
  lVar33 = lVar33 + 1;
  if (lVar33 == iVar10) goto LAB_1400c8f7f;
  goto LAB_1400c90f4;
code_r0x0001400c8d04:
  local_78 = local_150;
  if (local_b8._0_4_ < *(short *)((longlong)local_150 + 0x36)) {
    ppppppuVar29 = *(ulonglong *******)(local_150[1] + (ulonglong)(uVar11 & 0x7fffffff) * 0x18);
    if ((ppppppuVar29 != (ulonglong ******)0x0) && (local_100 != (ulonglong *******)0x0)) {
      pppppppuVar21 = local_100;
      if (*local_100 == ppppppuVar29) {
        pppppppuVar25 = (ulonglong *******)&local_100;
      }
      else {
        do {
          pppppppuVar25 = pppppppuVar21;
          pppppppuVar21 = (ulonglong *******)pppppppuVar25[3];
          if (pppppppuVar21 == (ulonglong *******)0x0) goto LAB_1400c93aa;
        } while (*pppppppuVar21 != ppppppuVar29);
        pppppppuVar25 = pppppppuVar25 + 3;
      }
      *pppppppuVar25 = pppppppuVar21[3];
      pppppppuVar21[3] = (ulonglong ******)local_88;
      iStack_80 = iStack_80 + 1;
      local_88 = pppppppuVar21;
    }
  }
LAB_1400c93aa:
  if (((int)uStack_7c < 0) && (local_100 != (ulonglong *******)0x0)) {
    pppppppuVar21 = local_100;
    if (*local_100 == (ulonglong ******)((longlong)local_150 + 0x34U)) {
      pppppppuVar25 = (ulonglong *******)&local_100;
    }
    else {
      do {
        pppppppuVar25 = pppppppuVar21;
        pppppppuVar21 = (ulonglong *******)pppppppuVar25[3];
        if (pppppppuVar21 == (ulonglong *******)0x0) goto LAB_1400c9406;
      } while (*pppppppuVar21 != (ulonglong ******)((longlong)local_150 + 0x34U));
      pppppppuVar25 = pppppppuVar25 + 3;
    }
    *pppppppuVar25 = pppppppuVar21[3];
    pppppppuVar21[3] = (ulonglong ******)local_88;
    iStack_80 = iStack_80 + 1;
    local_88 = pppppppuVar21;
  }
LAB_1400c9406:
  FUN_14007c460((longlong)&local_e8,(int *)local_150[4]);
  lVar27 = local_150[2];
  if (lVar27 != 0) {
    do {
      piVar6 = *(int **)(lVar27 + 0x50);
      if ((piVar6 != (int *)0x0) && (iVar10 = *piVar6, 0 < iVar10)) {
        plVar16 = (longlong *)(piVar6 + 2);
        for (; ((*plVar16 == 0 ||
                (uVar11 = FUN_14007c080((longlong)&local_e8,*plVar16), uVar11 == 0)) && (1 < iVar10)
               ); iVar10 = iVar10 + -1) {
          plVar16 = plVar16 + 4;
        }
      }
      lVar27 = *(longlong *)(lVar27 + 0x28);
    } while (lVar27 != 0);
  }
  if (local_148 != 0) {
    lVar27 = local_148;
    do {
      piVar6 = *(int **)(lVar27 + 0x50);
      if ((piVar6 != (int *)0x0) && (iVar10 = *piVar6, 0 < iVar10)) {
        plVar16 = (longlong *)(piVar6 + 2);
        for (; ((*plVar16 == 0 ||
                (uVar11 = FUN_14007c080((longlong)&local_e8,*plVar16), uVar11 == 0)) && (1 < iVar10)
               ); iVar10 = iVar10 + -1) {
          plVar16 = plVar16 + 4;
        }
      }
      lVar27 = *(longlong *)(lVar27 + 0x28);
    } while (lVar27 != 0);
  }
  bVar7 = true;
  plVar16 = local_150;
  if (0 < *(short *)((longlong)local_150 + 0x36)) {
    lVar33 = 0x10;
    lVar27 = 0;
    do {
      uVar3 = *(ushort *)(plVar16[1] + lVar33);
      if ((uVar3 != 0) && (*(char *)((longlong)plVar16 + 0x3f) == '\0')) {
        piVar6 = (int *)plVar16[10];
        if ((piVar6 != (int *)0x0) && ((int)(uint)uVar3 <= *piVar6)) {
          if (*(longlong *)(piVar6 + (ulonglong)uVar3 * 8 + -6) != 0) {
            FUN_14007c080((longlong)&local_e8,*(longlong *)(piVar6 + (ulonglong)uVar3 * 8 + -6));
            plVar16 = local_150;
          }
        }
      }
      lVar27 = lVar27 + 1;
      lVar33 = lVar33 + 0x18;
    } while (lVar27 < *(short *)((longlong)plVar16 + 0x36));
  }
LAB_1400c8d6d:
  lVar27 = plVar16[9];
  if (lVar27 != 0) {
    local_60 = local_88;
    iVar10 = iStack_80;
    do {
      iVar22 = *(int *)(lVar27 + 0x28);
      if (0 < (longlong)iVar22) {
        lVar33 = *(longlong *)(lVar27 + 0x10);
        lVar20 = 0;
LAB_1400c8df9:
        if (bVar7) {
          if (local_100 != (ulonglong *******)0x0 &&
              *(int *)(lVar27 + 0x40 + lVar20 * 0x10) == SUB84(local_b8,0)) {
            ppppppuVar29 = (ulonglong ******)(lVar20 * 0x10 + lVar27 + 0x40);
            pppppppuVar21 = (ulonglong *******)&local_100;
            pppppppuVar25 = local_100;
            if (*local_100 != ppppppuVar29) {
              do {
                pppppppuVar21 = pppppppuVar25;
                pppppppuVar25 = (ulonglong *******)pppppppuVar21[3];
                if (pppppppuVar25 == (ulonglong *******)0x0) goto LAB_1400c8e80;
              } while (*pppppppuVar25 != ppppppuVar29);
              pppppppuVar21 = pppppppuVar21 + 3;
            }
            *pppppppuVar21 = pppppppuVar25[3];
            pppppppuVar25[3] = (ulonglong ******)local_60;
            iVar10 = iVar10 + 1;
            local_88 = pppppppuVar25;
            local_60 = pppppppuVar25;
            iStack_80 = iVar10;
          }
        }
LAB_1400c8e80:
        if (lVar33 != 0) {
          lVar30 = 0;
          do {
            bVar1 = *(byte *)(lVar33 + lVar30);
            if (bVar1 == pbVar13[lVar30]) {
              if ((ulonglong)bVar1 == 0) goto code_r0x0001400c8eb7;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar13[lVar30]]) break;
            lVar30 = lVar30 + 1;
          } while( true );
        }
        goto LAB_1400c8df0;
      }
LAB_1400c8da0:
      lVar27 = *(longlong *)(lVar27 + 8);
    } while (lVar27 != 0);
  }
LAB_1400c91b1:
  plVar16 = local_a8;
  pcVar24 = (char *)&local_88;
  puVar28 = local_f0;
  puVar31 = local_98;
  uVar19 = FUN_1400cb5f0(local_a8,(longlong *)pcVar24,local_f0,local_98,SUB84(local_90,0));
  uVar9 = (uint)uVar19;
  puVar12 = local_b0;
  if (uVar9 == 0) goto LAB_1400c9297;
LAB_1400c91fa:
  puVar12 = local_b0;
  if (local_280 == 0) {
    *(uint *)((longlong)plVar16 + 0x24) = uVar9;
    if ((*(byte *)((longlong *)*plVar16 + 1) & 1) != 0) {
      if (uVar9 == 0x204) {
        pcVar24 = "abort due to ROLLBACK";
      }
      else if (uVar9 == 0x65) {
        pcVar24 = "no more rows available";
      }
      else if (uVar9 == 100) {
        pcVar24 = "another row available";
      }
      else {
        uVar9 = uVar9 & 0xff;
        pcVar24 = "unknown error";
        if ((uVar9 < 0x1d) && ((0x1410004UL >> ((ulonglong)uVar9 & 0x3f) & 1) == 0)) {
          pcVar24 = (&PTR_s_not_an_error_1401084f0)[uVar9];
        }
      }
      puVar28 = (ulonglong *)0xffffffffffffffff;
      puVar31 = (ulonglong *)CONCAT71((int7)((ulonglong)puVar31 >> 8),1);
      FUN_14000d980((longlong *)*plVar16,(undefined8 *)pcVar24,-1,'\x01',(undefined *)0x0);
    }
  }
  else {
    puVar28 = (ulonglong *)local_a0[1];
    puVar31 = (ulonglong *)local_a0[2];
    pcVar24 = &DAT_1400fd294;
    FUN_1400cbb20(plVar16,"",puVar28,puVar31);
  }
LAB_1400c9297:
  FUN_1400cbc60((longlong *)&local_288,pcVar24,(longlong)puVar28,(longlong *)puVar31);
  pppppppuVar21 = local_88;
LAB_1400c92bb:
  if (pppppppuVar21 == (ulonglong *******)0x0) {
    puVar12[0x3f] = local_f8;
    return;
  }
  pppppppuVar25 = (ulonglong *******)pppppppuVar21[3];
  if (puVar12 != (ulonglong *)0x0) {
    if (puVar12[0x60] != 0) {
      FUN_14001cf80((longlong)puVar12,(ulonglong)pppppppuVar21);
      pppppppuVar21 = pppppppuVar25;
      goto LAB_1400c92bb;
    }
    if ((ulonglong *******)puVar12[0x3e] <= pppppppuVar21) goto LAB_1400c9300;
    if ((ulonglong *******)puVar12[0x3c] <= pppppppuVar21) {
      *pppppppuVar21 = (ulonglong ******)puVar12[0x3b];
      puVar12[0x3b] = (ulonglong)pppppppuVar21;
      pppppppuVar21 = pppppppuVar25;
      goto LAB_1400c92bb;
    }
    if ((ulonglong *******)puVar12[0x3d] <= pppppppuVar21) {
      *pppppppuVar21 = (ulonglong ******)puVar12[0x39];
      puVar12[0x39] = (ulonglong)pppppppuVar21;
      pppppppuVar21 = pppppppuVar25;
      goto LAB_1400c92bb;
    }
  }
LAB_1400c9300:
  if (DAT_14011ca28 != 0) {
    iVar10 = (*DAT_14011ca60)(pppppppuVar21);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pppppppuVar21);
  pppppppuVar21 = pppppppuVar25;
  goto LAB_1400c92bb;
code_r0x0001400c8eb7:
  ppppppuVar29 = *(ulonglong *******)(lVar27 + 0x48 + lVar20 * 0x10);
  if (ppppppuVar29 != (ulonglong ******)0x0) {
    if (lVar15 != 0) {
      lVar30 = 0;
      do {
        bVar1 = *(byte *)((longlong)ppppppuVar29 + lVar30);
        if (bVar1 == *(byte *)(lVar15 + lVar30)) {
          if ((ulonglong)bVar1 == 0) goto code_r0x0001400c8f08;
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar15 + lVar30)]) break;
        lVar30 = lVar30 + 1;
      } while( true );
    }
  }
  goto LAB_1400c8df0;
code_r0x0001400c8f08:
  if (local_100 != (ulonglong *******)0x0) {
    pppppppuVar21 = (ulonglong *******)&local_100;
    pppppppuVar25 = local_100;
    if (*local_100 != ppppppuVar29) {
      do {
        pppppppuVar21 = pppppppuVar25;
        pppppppuVar25 = (ulonglong *******)pppppppuVar21[3];
        if (pppppppuVar25 == (ulonglong *******)0x0) goto LAB_1400c8df0;
      } while (*pppppppuVar25 != ppppppuVar29);
      pppppppuVar21 = pppppppuVar21 + 3;
    }
    *pppppppuVar21 = pppppppuVar25[3];
    pppppppuVar25[3] = (ulonglong ******)local_60;
    iVar10 = iVar10 + 1;
    local_88 = pppppppuVar25;
    local_60 = pppppppuVar25;
    iStack_80 = iVar10;
  }
LAB_1400c8df0:
  lVar20 = lVar20 + 1;
  if (lVar20 == iVar22) goto LAB_1400c8da0;
  goto LAB_1400c8df9;
}

