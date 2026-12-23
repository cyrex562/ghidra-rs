
undefined1 (*) [16]
FUN_1400b3730(longlong *param_1,longlong *param_2,undefined *param_3,ulonglong *param_4)

{
  undefined8 *puVar1;
  char cVar2;
  byte bVar3;
  undefined *puVar4;
  longlong lVar5;
  bool bVar6;
  uint uVar7;
  int iVar8;
  undefined1 (*pauVar9) [16];
  undefined **ppuVar10;
  longlong *plVar11;
  byte *pbVar12;
  undefined7 extraout_var;
  longlong *plVar13;
  uint *puVar14;
  uint *puVar15;
  int *piVar16;
  longlong lVar17;
  uint uVar18;
  longlong *plVar19;
  char *pcVar20;
  undefined *puVar21;
  undefined **local_108;
  undefined1 local_100 [16];
  undefined1 local_f0 [16];
  undefined1 local_e0 [16];
  byte local_d0 [4];
  undefined8 local_cc;
  undefined8 uStack_c4;
  undefined8 local_b8;
  undefined1 (*local_a8) [16];
  longlong *local_a0;
  longlong *local_98;
  undefined *local_90;
  longlong *local_88;
  undefined *local_80;
  ulonglong local_78;
  undefined1 (*local_70) [16];
  longlong *local_68;
  uint local_5c;
  
  local_5c = (uint)param_4;
  puVar21 = (undefined *)*param_1;
  plVar19 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar19 = param_1;
  }
  local_68 = param_1;
  if (puVar21 == (undefined *)0x0) {
    pauVar9 = (undefined1 (*) [16])FUN_140002c10(0x28);
    if (pauVar9 == (undefined1 (*) [16])0x0) {
      return (undefined1 (*) [16])0x0;
    }
    pauVar9[1] = (undefined1  [16])0x0;
    *pauVar9 = (undefined1  [16])0x0;
    *(undefined8 *)pauVar9[2] = 0;
    *(longlong *)(*pauVar9 + 8) = plVar19[0x2e];
    plVar19[0x2e] = (longlong)pauVar9;
    local_70 = (undefined1 (*) [16])FUN_140002c10(0x30);
  }
  else {
    pauVar9 = (undefined1 (*) [16])FUN_14001cfd0((longlong)puVar21,0x28);
    if (pauVar9 == (undefined1 (*) [16])0x0) {
      return (undefined1 (*) [16])0x0;
    }
    pauVar9[1] = (undefined1  [16])0x0;
    *pauVar9 = (undefined1  [16])0x0;
    *(undefined8 *)pauVar9[2] = 0;
    *(longlong *)(*pauVar9 + 8) = plVar19[0x2e];
    plVar19[0x2e] = (longlong)pauVar9;
    local_70 = (undefined1 (*) [16])FUN_14001cfd0((longlong)puVar21,0x30);
  }
  if (local_70 == (undefined1 (*) [16])0x0) {
    *(undefined8 *)pauVar9[1] = 0;
    return (undefined1 (*) [16])0x0;
  }
  local_70[2] = (undefined1  [16])0x0;
  local_70[1] = (undefined1  [16])0x0;
  *local_70 = (undefined1  [16])0x0;
  *(undefined1 (**) [16])pauVar9[1] = local_70;
  lVar17 = plVar19[2];
  *(undefined8 *)(local_70[2] + 8) = *(undefined8 *)(lVar17 + 0x120);
  *(undefined1 (**) [16])(lVar17 + 0x120) = local_70;
  *(longlong **)*pauVar9 = param_2;
  *(uint *)(pauVar9[1] + 8) = local_5c;
  *(undefined8 *)(pauVar9[1] + 0xc) = 0xffffffffffffffff;
  if (puVar21 == (undefined *)0x0) {
    ppuVar10 = (undefined **)FUN_140002c10(400);
LAB_1400b38eb:
    if (ppuVar10 == (undefined **)0x0) {
      return (undefined1 (*) [16])0x0;
    }
  }
  else {
    if (*(ushort *)(puVar21 + 0x1a4) < 400) {
      if (*(int *)(puVar21 + 0x1a0) == 0) {
        *(int *)(puVar21 + 0x1b4) = *(int *)(puVar21 + 0x1b4) + 1;
      }
      else if (puVar21[99] != '\0') {
        return (undefined1 (*) [16])0x0;
      }
LAB_1400b38de:
      ppuVar10 = (undefined **)FUN_14001d200((longlong)puVar21,400);
      goto LAB_1400b38eb;
    }
    ppuVar10 = *(undefined ***)(puVar21 + 0x1c8);
    if (ppuVar10 == (undefined **)0x0) {
      ppuVar10 = *(undefined ***)(puVar21 + 0x1c0);
      if (ppuVar10 == (undefined **)0x0) {
        *(int *)(puVar21 + 0x1b8) = *(int *)(puVar21 + 0x1b8) + 1;
        goto LAB_1400b38de;
      }
      *(undefined **)(puVar21 + 0x1c0) = *ppuVar10;
    }
    else {
      *(undefined **)(puVar21 + 0x1c8) = *ppuVar10;
    }
    *(int *)(puVar21 + 0x1b0) = *(int *)(puVar21 + 0x1b0) + 1;
  }
  FUN_1400d1de0((undefined1 (*) [16])(ppuVar10 + 1),0,0x188);
  local_100 = (undefined1  [16])0x0;
  local_f0 = (undefined1  [16])0x0;
  local_e0 = (undefined1  [16])0x0;
  *ppuVar10 = puVar21;
  ppuVar10[0x15] = param_3;
  ppuVar10[0x14] = (undefined *)plVar19;
  puVar4 = (undefined *)*param_2;
  ppuVar10[0x2a] = puVar4;
  *(char *)((longlong)ppuVar10 + 0xc4) = (char)param_2[2];
  *(int *)(ppuVar10 + 0x17) = (int)local_68[0x17];
  *(undefined1 *)((longlong)ppuVar10 + 0x25) = *(undefined1 *)((longlong)local_68 + 0x25);
  plVar13 = (longlong *)ppuVar10[2];
  local_108 = ppuVar10;
  if (plVar13 == (longlong *)0x0) {
    plVar13 = FUN_1400119b0((longlong *)ppuVar10);
    if (plVar13 != (longlong *)0x0) {
      puVar4 = (undefined *)*param_2;
      goto joined_r0x0001400b39b3;
    }
    FUN_1400123c0((longlong *)ppuVar10);
    if (puVar21 == (undefined *)0x0) goto LAB_1400b402b;
  }
  else {
joined_r0x0001400b39b3:
    if (puVar4 != (undefined *)0x0) {
      plVar11 = (longlong *)FUN_140011980();
      lVar17 = *plVar13;
      if (*(char *)(lVar17 + 99) == '\0') {
        lVar17 = plVar13[0x12] + (longlong)(int)plVar13[0x13] * 0x18;
        if (*(char *)(plVar13[0x12] + -0x17 + (longlong)(int)plVar13[0x13] * 0x18) == '\0') {
          if (plVar11 != (longlong *)0x0) {
            *(longlong **)(lVar17 + -8) = plVar11;
            *(undefined1 *)(lVar17 + -0x17) = 0xf9;
          }
        }
        else {
          param_4 = (ulonglong *)0xfffffff9;
          FUN_1400537b0(plVar13,lVar17 + -0x18,plVar11,0xfffffff9);
        }
      }
      else if (plVar11 != (longlong *)0x0) {
        if (*(longlong *)(lVar17 + 0x300) == 0) {
          if (plVar11 < *(longlong **)(lVar17 + 0x1f0)) {
            if (plVar11 < *(longlong **)(lVar17 + 0x1e0)) {
              if (plVar11 < *(longlong **)(lVar17 + 0x1e8)) goto LAB_1400b3a5e;
              *plVar11 = *(longlong *)(lVar17 + 0x1c8);
              *(longlong **)(lVar17 + 0x1c8) = plVar11;
            }
            else {
              *plVar11 = *(longlong *)(lVar17 + 0x1d8);
              *(longlong **)(lVar17 + 0x1d8) = plVar11;
            }
          }
          else {
LAB_1400b3a5e:
            if (DAT_14011ca28 != 0) {
              iVar8 = (*DAT_14011ca60)(plVar11);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(plVar11);
          }
        }
        else {
          FUN_14001cf80(lVar17,(ulonglong)plVar11);
        }
      }
    }
    local_a8 = pauVar9;
    local_98 = plVar19;
    local_88 = plVar13;
    local_80 = puVar21;
    if ((char *)param_2[3] == (char *)0x0) {
      local_78 = 0;
    }
    else {
      local_78 = 0;
      param_4 = (ulonglong *)0x0;
      pbVar12 = (byte *)FUN_14007fd20((longlong)puVar21,(char *)param_2[3],0,(undefined8 *)0x0);
      if ((puVar21[99] == '\0') &&
         (bVar6 = FUN_140082ca0(&local_108,(longlong)pbVar12),
         (int)CONCAT71(extraout_var,bVar6) == 0)) {
        uVar18 = *(int *)((longlong)ppuVar10 + 0x44) - 1;
        local_78 = (ulonglong)uVar18;
        *(uint *)((longlong)ppuVar10 + 0x44) = uVar18;
        param_4 = (ulonglong *)0x10;
        FUN_14007a650((ulonglong *)ppuVar10,pbVar12,local_78,0x10);
      }
      if (pbVar12 != (byte *)0x0) {
        FUN_14004fd70((longlong)puVar21,(char *)pbVar12);
      }
    }
    pcVar20 = (char *)param_2[7];
    local_a0 = param_2;
    if (pcVar20 != (char *)0x0) {
      puVar21 = *ppuVar10;
      plVar19 = (longlong *)ppuVar10[2];
      uVar18 = local_5c;
      local_90 = puVar21;
      do {
        uVar7 = uVar18;
        if (uVar18 == 0xb) {
          uVar7 = (uint)(byte)pcVar20[1];
        }
        *(char *)((longlong)ppuVar10 + 0xc6) = (char)uVar7;
        if (*(longlong *)(pcVar20 + 0x48) != 0) {
          plVar13 = (longlong *)FUN_140011980();
          param_4 = (ulonglong *)0x1;
          FUN_140073cc0(plVar19,0xb0,0x7fffffff,1,0,plVar13,0xfffffff9);
        }
        cVar2 = *pcVar20;
        if (cVar2 == '~') {
          piVar16 = FUN_1400b40d0((longlong *)ppuVar10,(longlong)pcVar20);
          pbVar12 = (byte *)FUN_14007ee00((longlong)puVar21,*(undefined1 **)(pcVar20 + 0x10),0);
          param_4 = (ulonglong *)FUN_14007f740((longlong)puVar21,*(longlong **)(pcVar20 + 0x38));
          bVar3 = *(byte *)((longlong)ppuVar10 + 0xc6);
          plVar13 = FUN_1400b4280((longlong)puVar21,*(undefined8 **)(pcVar20 + 0x40));
          FUN_140066820(ppuVar10,piVar16,pbVar12,param_4,(uint)bVar3,plVar13);
          iVar8 = (int)plVar19[0x13];
          lVar17 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar19 + 0x9c)) {
            *(int *)(plVar19 + 0x13) = iVar8 + 1;
            lVar5 = plVar19[0x12];
            *(undefined1 *)(lVar5 + lVar17 * 0x18) = 0x81;
            puVar1 = (undefined8 *)(lVar5 + 1 + lVar17 * 0x18);
            *puVar1 = 0;
            puVar1[1] = 0;
            *(undefined8 *)(lVar5 + 0x10 + lVar17 * 0x18) = 0;
          }
          else {
            param_4 = (ulonglong *)0x0;
            FUN_1400535b0((longlong)plVar19,0x81,0,0,0);
          }
          puVar21 = local_90;
          uVar18 = local_5c;
        }
        else {
          if (cVar2 == '\x7f') {
            puVar14 = (uint *)FUN_1400b40d0((longlong *)ppuVar10,(longlong)pcVar20);
            if (*(char **)(pcVar20 + 0x28) == (char *)0x0) {
              puVar15 = (uint *)0x0;
            }
            else {
              param_4 = (ulonglong *)0x0;
              puVar15 = (uint *)FUN_14007fd20((longlong)puVar21,*(char **)(pcVar20 + 0x28),0,
                                              (undefined8 *)0x0);
            }
            FUN_140062f30(ppuVar10,puVar14,puVar15);
          }
          else {
            if (cVar2 != -0x80) {
              pbVar12 = (byte *)FUN_14007ee00((longlong)puVar21,*(undefined1 **)(pcVar20 + 0x10),0);
              local_d0[0] = 4;
              local_b8 = 0;
              local_cc = 0;
              uStack_c4 = 0;
              FUN_14005fa20(ppuVar10,pbVar12,local_d0,(ulonglong)param_4);
              if (pbVar12 != (byte *)0x0) {
                FUN_140050200((longlong)puVar21,(undefined8 *)pbVar12,1);
              }
              goto LAB_1400b3b9b;
            }
            puVar14 = (uint *)FUN_1400b40d0((longlong *)ppuVar10,(longlong)pcVar20);
            puVar15 = (uint *)FUN_14007f0d0((longlong)puVar21,*(int **)(pcVar20 + 0x30),0);
            if (*(char **)(pcVar20 + 0x28) == (char *)0x0) {
              param_4 = (ulonglong *)0x0;
            }
            else {
              param_4 = (ulonglong *)
                        FUN_14007fd20((longlong)puVar21,*(char **)(pcVar20 + 0x28),0,
                                      (undefined8 *)0x0);
            }
            FUN_140064240(ppuVar10,puVar14,puVar15,(uint *)param_4,
                          (uint)*(byte *)((longlong)ppuVar10 + 0xc6),0);
          }
          iVar8 = (int)plVar19[0x13];
          lVar17 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar19 + 0x9c)) {
            *(int *)(plVar19 + 0x13) = iVar8 + 1;
            lVar5 = plVar19[0x12];
            *(undefined1 *)(lVar5 + lVar17 * 0x18) = 0x81;
            puVar1 = (undefined8 *)(lVar5 + 1 + lVar17 * 0x18);
            *puVar1 = 0;
            puVar1[1] = 0;
            *(undefined8 *)(lVar5 + 0x10 + lVar17 * 0x18) = 0;
          }
          else {
            param_4 = (ulonglong *)0x0;
            FUN_1400535b0((longlong)plVar19,0x81,0,0,0);
          }
        }
LAB_1400b3b9b:
        pcVar20 = *(char **)(pcVar20 + 0x50);
      } while (pcVar20 != (char *)0x0);
    }
    plVar13 = local_88;
    plVar19 = local_98;
    pauVar9 = local_a8;
    if ((uint)local_78 != 0) {
      plVar11 = (longlong *)local_88[3];
      uVar18 = ~(uint)local_78;
      if (*(int *)((longlong)plVar11 + 0x44) + (int)plVar11[9] < 0) {
        FUN_14007fcb0(plVar11,(longlong)local_88,uVar18);
      }
      else {
        *(int *)(plVar11[10] + (longlong)(int)uVar18 * 4) = (int)local_88[0x13];
      }
    }
    iVar8 = (int)plVar13[0x13];
    lVar17 = (longlong)iVar8;
    if (iVar8 < *(int *)((longlong)plVar13 + 0x9c)) {
      *(int *)(plVar13 + 0x13) = iVar8 + 1;
      lVar5 = plVar13[0x12];
      *(undefined1 *)(lVar5 + lVar17 * 0x18) = 0x45;
      *(undefined1 (*) [16])(lVar5 + 1 + lVar17 * 0x18) = (undefined1  [16])0x0;
      *(undefined8 *)(lVar5 + 0x10 + lVar17 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar13,0x45,0,0,0);
    }
    puVar21 = local_80;
    plVar13 = local_a0;
    if ((int)local_68[6] == 0) {
      local_68[1] = (longlong)ppuVar10[1];
      *(undefined4 *)(local_68 + 6) = *(undefined4 *)(ppuVar10 + 6);
      *(undefined4 *)(local_68 + 3) = *(undefined4 *)(ppuVar10 + 3);
    }
    else {
      puVar1 = (undefined8 *)ppuVar10[1];
      if (puVar1 != (undefined8 *)0x0) {
        puVar4 = *ppuVar10;
        if (puVar4 == (undefined *)0x0) {
LAB_1400b3f4b:
          if (DAT_14011ca28 != 0) {
            iVar8 = (*DAT_14011ca60)(puVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar1);
        }
        else if (*(longlong *)(puVar4 + 0x300) == 0) {
          if (*(undefined8 **)(puVar4 + 0x1f0) <= puVar1) goto LAB_1400b3f4b;
          if (puVar1 < *(undefined8 **)(puVar4 + 0x1e0)) {
            if (puVar1 < *(undefined8 **)(puVar4 + 0x1e8)) goto LAB_1400b3f4b;
            *puVar1 = *(undefined8 *)(puVar4 + 0x1c8);
            *(undefined8 **)(puVar4 + 0x1c8) = puVar1;
          }
          else {
            *puVar1 = *(undefined8 *)(puVar4 + 0x1d8);
            *(undefined8 **)(puVar4 + 0x1d8) = puVar1;
          }
        }
        else {
          FUN_14001cf80((longlong)puVar4,(ulonglong)puVar1);
        }
      }
    }
    plVar11 = local_88;
    if ((puVar21[99] == '\0') && ((int)local_68[6] == 0)) {
      lVar17 = local_88[0x12];
      FUN_140053900(local_88,(int *)(plVar19 + 0x10));
      *(int *)(*local_70 + 8) = (int)plVar11[0x13];
      plVar11[0x12] = 0;
      *(longlong *)*local_70 = lVar17;
    }
    *(ulonglong *)(*local_70 + 0xc) =
         CONCAT44((int)*(undefined8 *)((longlong)ppuVar10 + 0x34),
                  (int)((ulonglong)*(undefined8 *)((longlong)ppuVar10 + 0x34) >> 0x20));
    *(longlong **)local_70[2] = plVar13;
    *(undefined4 *)(pauVar9[1] + 0xc) = *(undefined4 *)((longlong)ppuVar10 + 0xbc);
    *(undefined4 *)pauVar9[2] = *(undefined4 *)(ppuVar10 + 0x18);
    FUN_1400302c0(plVar11);
    FUN_1400123c0((longlong *)ppuVar10);
  }
  if (*(longlong *)(puVar21 + 0x300) != 0) {
    FUN_14001cf80((longlong)puVar21,(ulonglong)ppuVar10);
    return pauVar9;
  }
  if (ppuVar10 < *(undefined ***)(puVar21 + 0x1f0)) {
    if (*(undefined ***)(puVar21 + 0x1e0) <= ppuVar10) {
      *ppuVar10 = *(undefined **)(puVar21 + 0x1d8);
      *(undefined ***)(puVar21 + 0x1d8) = ppuVar10;
      return pauVar9;
    }
    if (*(undefined ***)(puVar21 + 0x1e8) <= ppuVar10) {
      *ppuVar10 = *(undefined **)(puVar21 + 0x1c8);
      *(undefined ***)(puVar21 + 0x1c8) = ppuVar10;
      return pauVar9;
    }
  }
LAB_1400b402b:
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(ppuVar10);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(ppuVar10);
  return pauVar9;
}

