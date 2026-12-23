
void FUN_140088f80(longlong *param_1,uint *param_2,undefined2 *param_3,undefined8 *param_4)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  char cVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  undefined1 (*pauVar9) [16];
  uint *puVar10;
  char *pcVar11;
  byte *pbVar12;
  ulonglong uVar13;
  undefined1 (*pauVar14) [16];
  int *piVar15;
  byte bVar16;
  byte *pbVar17;
  int *piVar18;
  ulonglong uVar19;
  longlong *plVar20;
  undefined1 (*pauVar21) [16];
  longlong lVar22;
  char *pcVar23;
  undefined8 local_68;
  undefined8 *puStack_60;
  longlong local_58;
  uint local_44;
  
  lVar1 = *param_1;
  local_68 = 0;
  puStack_60 = (undefined8 *)0x0;
  local_58 = 0;
  if (param_2 == (uint *)0x0) {
    *param_3 = 0;
    *param_4 = 0;
    pauVar9 = (undefined1 (*) [16])0x0;
  }
  else {
    uVar7 = *param_2;
    uVar19 = (longlong)(int)uVar7 * 0x18;
    if (lVar1 == 0) {
      pauVar9 = (undefined1 (*) [16])FUN_140002c10(uVar19);
    }
    else {
      pauVar9 = (undefined1 (*) [16])FUN_14001cfd0(lVar1,uVar19);
    }
    if (pauVar9 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar9,0,uVar19);
    }
    uVar6 = 0x7fff;
    if ((int)uVar7 < 0x7fff) {
      uVar6 = uVar7;
    }
    *param_3 = (short)uVar6;
    *param_4 = pauVar9;
    if (0 < (int)uVar7) {
      uVar19 = 0;
      pauVar21 = pauVar9;
LAB_1400890e9:
      if (*(char *)(lVar1 + 99) == '\0') {
        puVar10 = param_2 + uVar19 * 8 + 2;
        pcVar23 = *(char **)(param_2 + uVar19 * 8 + 4);
        if ((pcVar23 != (char *)0x0) && ((puVar10[5] & 3) == 0)) {
LAB_1400891b9:
          lVar22 = 0;
          do {
            bVar16 = pcVar23[lVar22];
            if (bVar16 == (&DAT_14010498c)[lVar22]) {
              if ((ulonglong)bVar16 == 0) goto LAB_140089212;
            }
            else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[(byte)(&DAT_14010498c)[lVar22]])
            goto code_r0x0001400891e1;
            lVar22 = lVar22 + 1;
          } while( true );
        }
        while( true ) {
          pcVar11 = *(char **)puVar10;
          if ((*(uint *)(pcVar11 + 4) & 0x41000) == 0) break;
          if ((*(uint *)(pcVar11 + 4) & 0x40000) == 0) {
            puVar10 = (uint *)(pcVar11 + 0x10);
          }
          else {
            puVar10 = (uint *)(*(longlong *)(pcVar11 + 0x20) + 8);
          }
        }
        for (; cVar4 = *pcVar11, cVar4 == -0x74; pcVar11 = *(char **)(pcVar11 + 0x18)) {
        }
        if (cVar4 == ';') {
          pcVar23 = *(char **)(pcVar11 + 8);
        }
        else if (((cVar4 == -0x5a) && ((pcVar11[7] & 3U) == 0)) &&
                (lVar22 = *(longlong *)(pcVar11 + 0x40), lVar22 != 0)) {
          uVar5 = *(ushort *)(pcVar11 + 0x30);
          if ((short)uVar5 < 0) {
            uVar5 = *(ushort *)(lVar22 + 0x34);
            pcVar23 = "rowid";
            if ((short)uVar5 < 0) goto LAB_1400891b9;
          }
          pcVar23 = *(char **)(*(longlong *)(lVar22 + 8) + (ulonglong)uVar5 * 0x18);
        }
        if (pcVar23 != (char *)0x0) goto LAB_1400891b9;
LAB_140089212:
        pbVar12 = (byte *)FUN_140011980();
        local_44 = 0;
        if (pbVar12 != (byte *)0x0) {
LAB_140089299:
          piVar15 = (int *)((longlong)&local_68 + 4);
          piVar18 = (int *)&local_68;
          if (local_58 != 0) {
            bVar16 = *pbVar12;
            if (bVar16 == 0) {
              uVar7 = 0;
            }
            else {
              uVar7 = 0;
              pbVar17 = pbVar12;
              do {
                pbVar17 = pbVar17 + 1;
                uVar7 = ((byte)(&DAT_1400fd2b0)[bVar16] + uVar7) * -0x61c8864f;
                bVar16 = *pbVar17;
              } while (bVar16 != 0);
            }
            piVar15 = (int *)(local_58 + ((ulonglong)uVar7 % (local_68 & 0xffffffff)) * 0x10);
            piVar18 = piVar15;
          }
          iVar8 = *piVar15;
          piVar15 = (int *)&DAT_14011eb38;
          if (iVar8 != 0) {
            piVar15 = piVar18 + 2;
LAB_140089318:
            piVar15 = *(int **)piVar15;
            iVar8 = iVar8 + -1;
            lVar22 = 0;
            do {
              bVar16 = *(byte *)(*(longlong *)(piVar15 + 6) + lVar22);
              if (bVar16 == pbVar12[lVar22]) {
                if ((ulonglong)bVar16 == 0) break;
              }
              else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[pbVar12[lVar22]])
              goto LAB_140089360;
              lVar22 = lVar22 + 1;
            } while( true );
          }
          goto LAB_140089370;
        }
LAB_1400890c0:
        *(undefined8 *)*pauVar21 = 0;
        (*pauVar21)[0xe] = 0;
        goto LAB_1400890d7;
      }
      uVar6 = (uint)uVar19;
      goto LAB_1400894dc;
    }
  }
  local_68 = 0;
  puStack_60 = (undefined8 *)0x0;
  local_58 = 0;
  if (*(char *)(lVar1 + 99) == '\0') {
    return;
  }
  goto LAB_140089082;
code_r0x0001400891e1:
  lVar22 = 0;
  do {
    bVar16 = pcVar23[lVar22];
    if (bVar16 == "false"[lVar22]) {
      if ((ulonglong)bVar16 == 0) goto LAB_140089212;
    }
    else if ((&DAT_1400fd2b0)[bVar16] != (&DAT_1400fd2b0)[(byte)"false"[lVar22]]) {
      lVar22 = FUN_1400d1d60((longlong)pcVar23);
      uVar13 = lVar22 + 1;
      if (lVar1 == 0) {
        pbVar12 = (byte *)FUN_140002c10(uVar13);
      }
      else {
        pbVar12 = (byte *)FUN_14001cfd0(lVar1,uVar13);
      }
      if (pbVar12 != (byte *)0x0) {
        FUN_1400d2d90((undefined8 *)pbVar12,(undefined8 *)pcVar23,uVar13);
        local_44 = 0;
        goto LAB_140089299;
      }
      local_44 = 0;
      goto LAB_1400890c0;
    }
    lVar22 = lVar22 + 1;
  } while( true );
LAB_140089360:
  if (iVar8 == 0) goto code_r0x000140089364;
  goto LAB_140089318;
code_r0x000140089364:
  piVar15 = (int *)&DAT_14011eb38;
LAB_140089370:
  if (*(longlong *)(piVar15 + 4) != 0) {
    uVar7 = FUN_1400d1d60((longlong)pbVar12);
    if ((uVar7 & 0x3fffffff) == 0) {
      plVar20 = (longlong *)0x0;
    }
    else {
      uVar13 = (ulonglong)(uVar7 & 0x3fffffff);
      do {
        if (uVar13 < 2) {
          uVar13 = 0;
          break;
        }
        lVar22 = uVar13 - 1;
        uVar13 = uVar13 - 1;
      } while (0xf5 < (byte)(pbVar12[lVar22] - 0x3a));
      plVar20 = (longlong *)(ulonglong)(uVar7 & 0x3fffffff);
      if (pbVar12[uVar13 & 0xffffffff] == 0x3a) {
        plVar20 = (longlong *)(uVar13 & 0xffffffff);
      }
    }
    local_44 = local_44 + 1;
    pbVar17 = (byte *)FUN_140011980();
    if (3 < local_44) {
      FUN_140006080(4,(longlong)&local_44,plVar20,(longlong)pbVar12);
    }
    pbVar12 = pbVar17;
    if (pbVar17 == (byte *)0x0) goto LAB_1400890c0;
    goto LAB_140089299;
  }
  *(byte **)*pauVar21 = pbVar12;
  bVar16 = *pbVar12;
  if (bVar16 == 0) {
    cVar4 = '\0';
  }
  else {
    cVar4 = '\0';
    pbVar17 = pbVar12;
    do {
      pbVar17 = pbVar17 + 1;
      cVar4 = cVar4 + (&DAT_1400fd2b0)[bVar16];
      bVar16 = *pbVar17;
    } while (bVar16 != 0);
  }
  (*pauVar21)[0xe] = cVar4;
  pauVar14 = (undefined1 (*) [16])FUN_14004e370((uint *)&local_68,pbVar12,(longlong)pauVar21);
  if (((pauVar14 == pauVar21) && (*(char *)(lVar1 + 99) == '\0')) &&
     (*(char *)(lVar1 + 100) == '\0')) {
    *(undefined1 *)(lVar1 + 99) = 1;
    if (0 < *(int *)(lVar1 + 0xe4)) {
      *(undefined4 *)(lVar1 + 0x198) = 1;
    }
    *(int *)(lVar1 + 0x1a0) = *(int *)(lVar1 + 0x1a0) + 1;
    *(undefined2 *)(lVar1 + 0x1a4) = 0;
    if (*(longlong *)(lVar1 + 0x160) != 0) {
      *(undefined4 *)(*(longlong *)(lVar1 + 0x160) + 0x18) = 7;
    }
  }
LAB_1400890d7:
  uVar19 = uVar19 + 1;
  pauVar21 = (undefined1 (*) [16])(pauVar21[1] + 8);
  if (uVar19 == uVar6) goto LAB_1400894dc;
  goto LAB_1400890e9;
LAB_1400894dc:
  lVar22 = local_58;
  puVar3 = puStack_60;
  puStack_60 = (undefined8 *)0x0;
  if (local_58 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(local_58);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar22);
  }
  local_58 = 0;
  local_68 = local_68 & 0xffffffff00000000;
  while (puVar3 != (undefined8 *)0x0) {
    puVar2 = (undefined8 *)*puVar3;
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(puVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar3);
    puVar3 = puVar2;
  }
  local_68 = local_68 & 0xffffffff;
  if (*(char *)(lVar1 + 99) == '\0') {
    return;
  }
  if (uVar6 != 0) {
    lVar22 = 0;
    do {
      puVar3 = *(undefined8 **)(*pauVar9 + lVar22);
      if (puVar3 != (undefined8 *)0x0) {
        if (lVar1 == 0) {
LAB_140089600:
          if (DAT_14011ca28 != 0) {
            iVar8 = (*DAT_14011ca60)(puVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar3);
        }
        else if (*(longlong *)(lVar1 + 0x300) == 0) {
          if (*(undefined8 **)(lVar1 + 0x1f0) <= puVar3) goto LAB_140089600;
          if (puVar3 < *(undefined8 **)(lVar1 + 0x1e0)) {
            if (puVar3 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_140089600;
            *puVar3 = *(undefined8 *)(lVar1 + 0x1c8);
            *(undefined8 **)(lVar1 + 0x1c8) = puVar3;
          }
          else {
            *puVar3 = *(undefined8 *)(lVar1 + 0x1d8);
            *(undefined8 **)(lVar1 + 0x1d8) = puVar3;
          }
        }
        else {
          FUN_14001cf80(lVar1,(ulonglong)puVar3);
        }
      }
      lVar22 = lVar22 + 0x18;
    } while ((ulonglong)uVar6 * 0x18 != lVar22);
  }
LAB_140089082:
  if (pauVar9 == (undefined1 (*) [16])0x0) goto LAB_1400896a1;
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)pauVar9);
      goto LAB_1400896a1;
    }
    if (pauVar9 < *(undefined1 (**) [16])(lVar1 + 0x1f0)) {
      if (*(undefined1 (**) [16])(lVar1 + 0x1e0) <= pauVar9) {
        *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined1 (**) [16])(lVar1 + 0x1d8) = pauVar9;
        goto LAB_1400896a1;
      }
      if (*(undefined1 (**) [16])(lVar1 + 0x1e8) <= pauVar9) {
        *(undefined8 *)*pauVar9 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined1 (**) [16])(lVar1 + 0x1c8) = pauVar9;
        goto LAB_1400896a1;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(pauVar9);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar9);
LAB_1400896a1:
  *param_4 = 0;
  *param_3 = 0;
  return;
}

