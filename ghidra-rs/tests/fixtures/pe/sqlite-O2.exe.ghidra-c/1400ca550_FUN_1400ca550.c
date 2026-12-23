
void FUN_1400ca550(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  byte *pbVar2;
  ulonglong *puVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  int *piVar6;
  longlong ****pppplVar7;
  uint uVar8;
  int iVar9;
  byte *pbVar10;
  longlong lVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  longlong ****pppplVar14;
  char *pcVar15;
  byte *pbVar16;
  longlong *plVar17;
  byte *pbVar18;
  longlong lVar19;
  longlong lVar20;
  undefined *local_228 [3];
  uint local_210;
  longlong local_f0;
  longlong local_e8;
  longlong local_e0;
  longlong ****local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined **local_70;
  code *local_68;
  code *local_60;
  undefined8 local_58;
  undefined8 uStack_50;
  longlong ****local_48;
  
  pbVar2 = *(byte **)(*param_1 + 0x28);
  puVar3 = (ulonglong *)*param_3;
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400ca5ae:
    pcVar15 = (char *)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pcVar15 = (char *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400ca5ae;
    pcVar15 = (char *)FUN_140033110(puVar3,1);
  }
  puVar3 = (ulonglong *)param_3[1];
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400ca5e5:
    pbVar10 = (byte *)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pbVar10 = (byte *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400ca5e5;
    pbVar10 = (byte *)FUN_140033110(puVar3,1);
  }
  uVar4 = *(undefined8 *)(pbVar2 + 0x1f8);
  pbVar2[0x1f8] = 0;
  pbVar2[0x1f9] = 0;
  pbVar2[0x1fa] = 0;
  pbVar2[0x1fb] = 0;
  pbVar2[0x1fc] = 0;
  pbVar2[0x1fd] = 0;
  pbVar2[0x1fe] = 0;
  pbVar2[0x1ff] = 0;
  uVar8 = *(uint *)(pbVar2 + 0x28);
  if (0 < (int)uVar8) {
    lVar11 = *(longlong *)(pbVar2 + 0x20);
    if (uVar8 == 1) {
      uVar12 = 0;
    }
    else {
      plVar17 = (longlong *)(lVar11 + 0x28);
      uVar12 = 0;
      do {
        puVar5 = (undefined8 *)plVar17[-4];
        if (puVar5 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar5[1] + 8) = *puVar5;
        }
        puVar5 = (undefined8 *)*plVar17;
        if (puVar5 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar5[1] + 8) = *puVar5;
        }
        uVar12 = uVar12 + 2;
        plVar17 = plVar17 + 8;
      } while ((uVar8 & 0x7ffffffe) != uVar12);
      if ((uVar8 & 1) == 0) goto LAB_1400ca684;
    }
    puVar5 = *(undefined8 **)(lVar11 + 8 + uVar12 * 0x20);
    if (puVar5 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar5[1] + 8) = *puVar5;
    }
  }
LAB_1400ca684:
  if (((longlong ****)pcVar15 == (longlong ****)0x0) || (pbVar10 == (byte *)0x0))
  goto LAB_1400caa36;
  pbVar16 = pbVar2;
  pbVar18 = pbVar10;
  uVar8 = FUN_1400caa60(local_228,(longlong)pcVar15,pbVar2,pbVar10,0);
  if (uVar8 == 0) {
    local_98 = (longlong ****)0x0;
    uStack_90 = 0;
    local_88 = 0;
    uStack_80 = 0;
    local_58 = 0;
    uStack_50 = 0;
    local_68 = FUN_1400cbfe0;
    local_60 = FUN_1400cad10;
    local_48 = (longlong ****)&local_98;
    local_70 = local_228;
    if (local_f0 == 0) {
      if (local_e8 == 0) {
        uVar12 = FUN_1400cad40((ulonglong *)local_228);
        uVar8 = (uint)uVar12;
        if (uVar8 != 0) goto LAB_1400ca8f3;
        FUN_1400cb410((longlong *)&local_70,local_e0);
      }
      else {
        piVar6 = *(int **)(local_e8 + 0x50);
        if ((piVar6 != (int *)0x0) && (iVar9 = *piVar6, 0 < iVar9)) {
          plVar17 = (longlong *)(piVar6 + 2);
          for (; ((*plVar17 == 0 ||
                  (uVar8 = FUN_14007c080((longlong)&local_70,*plVar17), uVar8 == 0)) && (1 < iVar9))
              ; iVar9 = iVar9 + -1) {
            plVar17 = plVar17 + 4;
          }
        }
        if (*(longlong *)(local_e8 + 0x48) != 0) {
          FUN_14007c080((longlong)&local_70,*(longlong *)(local_e8 + 0x48));
        }
      }
    }
    else if (*(char *)(local_f0 + 0x3f) == '\x02') {
      pppplVar14 = *(longlong *****)(local_f0 + 0x40);
      *(uint *)((longlong)pppplVar14 + 4) = *(uint *)((longlong)pppplVar14 + 4) & 0xffdfffff;
      local_210 = 0;
      pbVar16 = (byte *)0x0;
      pcVar15 = (char *)pppplVar14;
      FUN_140086490((longlong *)local_228,(longlong)pppplVar14,0);
      uVar8 = 7;
      if (pbVar2[99] == 0) {
        uVar8 = local_210;
      }
      if (uVar8 != 0) goto LAB_1400ca8f3;
      FUN_14007c190((longlong *)&local_70,(longlong)pppplVar14);
    }
    else {
      piVar6 = *(int **)(local_f0 + 0x20);
      if ((piVar6 != (int *)0x0) && (iVar9 = *piVar6, 0 < iVar9)) {
        plVar17 = (longlong *)(piVar6 + 2);
        for (; ((*plVar17 == 0 || (uVar8 = FUN_14007c080((longlong)&local_70,*plVar17), uVar8 == 0))
               && (1 < iVar9)); iVar9 = iVar9 + -1) {
          plVar17 = plVar17 + 4;
        }
      }
      if (0 < *(short *)(local_f0 + 0x36)) {
        lVar20 = 0x10;
        lVar19 = 0;
        lVar11 = local_f0;
        do {
          uVar1 = *(ushort *)(*(longlong *)(lVar11 + 8) + lVar20);
          if ((uVar1 != 0) && (*(char *)(lVar11 + 0x3f) == '\0')) {
            piVar6 = *(int **)(lVar11 + 0x50);
            if ((piVar6 != (int *)0x0) && ((int)(uint)uVar1 <= *piVar6)) {
              if (*(longlong *)(piVar6 + (ulonglong)uVar1 * 8 + -6) != 0) {
                FUN_14007c080((longlong)&local_70,*(longlong *)(piVar6 + (ulonglong)uVar1 * 8 + -6))
                ;
                lVar11 = local_f0;
              }
            }
          }
          lVar19 = lVar19 + 1;
          lVar20 = lVar20 + 0x18;
        } while (lVar19 < *(short *)(lVar11 + 0x36));
      }
    }
    pcVar15 = (char *)&local_98;
    pbVar18 = (byte *)0x0;
    uVar13 = FUN_1400cb5f0(param_1,(longlong *)pcVar15,(undefined8 *)pbVar10,(undefined8 *)0x0,0);
    uVar8 = (uint)uVar13;
    pbVar16 = pbVar10;
LAB_1400ca8f3:
    pppplVar14 = local_98;
LAB_1400ca90b:
    if (pppplVar14 == (longlong ****)0x0) goto LAB_1400ca9aa;
    pppplVar7 = (longlong ****)pppplVar14[3];
    if (pbVar2 != (byte *)0x0) {
      if (*(longlong *)(pbVar2 + 0x300) != 0) {
        FUN_14001cf80((longlong)pbVar2,(ulonglong)pppplVar14);
        pcVar15 = (char *)pppplVar14;
        pppplVar14 = pppplVar7;
        goto LAB_1400ca90b;
      }
      if (*(longlong *****)(pbVar2 + 0x1f0) <= pppplVar14) goto LAB_1400ca950;
      if (*(longlong *****)(pbVar2 + 0x1e0) <= pppplVar14) {
        *pppplVar14 = *(longlong ****)(pbVar2 + 0x1d8);
        *(longlong *****)(pbVar2 + 0x1d8) = pppplVar14;
        pppplVar14 = pppplVar7;
        goto LAB_1400ca90b;
      }
      if (*(longlong *****)(pbVar2 + 0x1e8) <= pppplVar14) {
        *pppplVar14 = *(longlong ****)(pbVar2 + 0x1c8);
        *(longlong *****)(pbVar2 + 0x1c8) = pppplVar14;
        pppplVar14 = pppplVar7;
        goto LAB_1400ca90b;
      }
    }
LAB_1400ca950:
    if (DAT_14011ca28 != 0) {
      iVar9 = (*DAT_14011ca60)(pppplVar14);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pppplVar14);
    pppplVar14 = pppplVar7;
    goto LAB_1400ca90b;
  }
LAB_1400ca9af:
  *(uint *)((longlong)param_1 + 0x24) = uVar8;
  if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
    if (uVar8 == 0x204) {
      pcVar15 = "abort due to ROLLBACK";
    }
    else if (uVar8 == 0x65) {
      pcVar15 = "no more rows available";
    }
    else if (uVar8 == 100) {
      pcVar15 = "another row available";
    }
    else {
      uVar8 = uVar8 & 0xff;
      pcVar15 = "unknown error";
      if ((uVar8 < 0x1d) && ((0x1410004UL >> ((ulonglong)uVar8 & 0x3f) & 1) == 0)) {
        pcVar15 = (&PTR_s_not_an_error_1401084f0)[uVar8];
      }
    }
    pbVar16 = (byte *)0xffffffffffffffff;
    pbVar18 = (byte *)CONCAT71((int7)((ulonglong)pbVar18 >> 8),1);
    FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar15,-1,'\x01',(undefined *)0x0);
  }
  goto LAB_1400caa2d;
LAB_1400ca9aa:
  if (uVar8 != 0) goto LAB_1400ca9af;
LAB_1400caa2d:
  FUN_1400cbc60((longlong *)local_228,pcVar15,(longlong)pbVar16,(longlong *)pbVar18);
LAB_1400caa36:
  *(undefined8 *)(pbVar2 + 0x1f8) = uVar4;
  return;
}

