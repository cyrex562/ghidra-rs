
/* WARNING: Type propagation algorithm not settling */

void FUN_1400c9560(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ulonglong *******pppppppuVar2;
  ulonglong *puVar3;
  double *pdVar4;
  ulonglong *****pppppuVar5;
  double dVar6;
  uint uVar7;
  int iVar8;
  ulonglong *******pppppppuVar9;
  byte *pbVar10;
  ulonglong *******pppppppuVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  ulonglong ******ppppppuVar14;
  longlong lVar15;
  char *pcVar16;
  ulonglong *******pppppppuVar17;
  ulonglong ******ppppppuVar18;
  longlong lVar19;
  ulonglong *******pppppppuVar20;
  bool bVar21;
  ulonglong *****local_288;
  longlong local_280;
  uint local_270;
  int local_258;
  ulonglong *local_150;
  ulonglong *local_148;
  longlong local_140;
  ulonglong *******local_100;
  ulonglong ******local_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  ulonglong *****local_c0;
  code *local_b8;
  code *local_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  ulonglong *******local_98;
  ulonglong ******local_90;
  ulonglong *******local_88;
  ulonglong ******local_80;
  ulonglong *******local_78;
  undefined8 uStack_70;
  ulonglong *local_68;
  undefined8 uStack_60;
  
  pppppppuVar2 = *(ulonglong ********)(*param_1 + 0x28);
  puVar3 = (ulonglong *)*param_3;
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400c95c2:
    pcVar16 = (char *)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pcVar16 = (char *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400c95c2;
    pcVar16 = (char *)FUN_140033110(puVar3,1);
  }
  puVar3 = (ulonglong *)param_3[3];
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400c95f9:
    pppppppuVar9 = (ulonglong *******)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pppppppuVar9 = (ulonglong *******)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400c95f9;
    pppppppuVar9 = (ulonglong *******)FUN_140033110(puVar3,1);
  }
  puVar3 = (ulonglong *)param_3[4];
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400c9630:
    pbVar10 = (byte *)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pbVar10 = (byte *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400c9630;
    pbVar10 = (byte *)FUN_140033110(puVar3,1);
  }
  puVar3 = (ulonglong *)param_3[5];
  if (puVar3 == (ulonglong *)0x0) {
LAB_1400c9667:
    pppppppuVar17 = (ulonglong *******)0x0;
  }
  else if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pppppppuVar17 = (ulonglong *******)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) goto LAB_1400c9667;
    pppppppuVar17 = (ulonglong *******)FUN_140033110(puVar3,1);
  }
  pdVar4 = (double *)param_3[6];
  dVar6 = pdVar4[1];
  if (((ulonglong)dVar6 & 0x24) == 0) {
    if (((ulonglong)dVar6 & 8) == 0) {
      if ((((ulonglong)dVar6 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        iVar8 = 0;
      }
      else {
        lVar15 = FUN_140034180((longlong)pdVar4);
        iVar8 = (int)lVar15;
      }
    }
    else {
      lVar15 = FUN_140034140(*pdVar4);
      iVar8 = (int)lVar15;
    }
  }
  else {
    iVar8 = SUB84(*pdVar4,0);
  }
  if (((pppppppuVar9 == (ulonglong *******)0x0) || (pbVar10 == (byte *)0x0)) ||
     (pppppppuVar17 == (ulonglong *******)0x0)) {
    return;
  }
  local_90 = pppppppuVar2[0x3f];
  pppppppuVar2[0x3f] = (ulonglong ******)0x0;
  uVar7 = *(uint *)(pppppppuVar2 + 5);
  if (0 < (int)uVar7) {
    ppppppuVar14 = pppppppuVar2[4];
    if (uVar7 == 1) {
      uVar12 = 0;
    }
    else {
      ppppppuVar18 = ppppppuVar14 + 5;
      uVar12 = 0;
      do {
        pppppuVar5 = ppppppuVar18[-4];
        if (pppppuVar5 != (ulonglong *****)0x0) {
          pppppuVar5[1][1] = (ulonglong ***)*pppppuVar5;
        }
        pppppuVar5 = *ppppppuVar18;
        if (pppppuVar5 != (ulonglong *****)0x0) {
          pppppuVar5[1][1] = (ulonglong ***)*pppppuVar5;
        }
        uVar12 = uVar12 + 2;
        ppppppuVar18 = ppppppuVar18 + 8;
      } while ((uVar7 & 0x7ffffffe) != uVar12);
      if ((uVar7 & 1) == 0) goto LAB_1400c9774;
    }
    pppppuVar5 = ppppppuVar14[uVar12 * 4 + 1];
    if (pppppuVar5 != (ulonglong *****)0x0) {
      pppppuVar5[1][1] = (ulonglong ***)*pppppuVar5;
    }
  }
LAB_1400c9774:
  local_68 = (ulonglong *)0x0;
  uStack_60 = 0;
  local_78 = (ulonglong *******)0x0;
  uStack_70 = 0;
  local_88 = pppppppuVar17;
  local_68 = (ulonglong *)FUN_14001a970((longlong)pppppppuVar2,pbVar10,(longlong)pcVar16);
  local_a8 = 0;
  uStack_a0 = 0;
  local_c0 = (ulonglong *****)&local_288;
  local_b8 = FUN_1400cbe70;
  local_b0 = FUN_1400cbef0;
  local_98 = (ulonglong *******)&local_78;
  pppppppuVar17 = pppppppuVar2;
  pppppppuVar11 = pppppppuVar9;
  uVar7 = FUN_1400caa60((undefined **)local_c0,(longlong)pcVar16,(undefined *)pppppppuVar2,
                        (byte *)pppppppuVar9,iVar8);
  if (uVar7 == 0) {
    ppppppuVar14 = pppppppuVar2[6];
    if (local_150 == (ulonglong *)0x0) {
      if (local_148 == (ulonglong *)0x0) {
        ppppppuVar18 = *(ulonglong *******)(local_140 + 8);
        if (ppppppuVar18 != (ulonglong ******)0x0) {
          pcVar16 = (char *)0x0;
          pppppppuVar17 = (ulonglong *******)&DAT_1400fd2b0;
          do {
            bVar1 = *(byte *)((longlong)ppppppuVar18 + (longlong)pcVar16);
            if (bVar1 == pbVar10[(longlong)pcVar16]) {
              if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9ab7;
            }
            else {
              pppppppuVar11 = (ulonglong *******)(ulonglong)(byte)(&DAT_1400fd2b0)[bVar1];
              if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar10[(longlong)pcVar16]]) break;
            }
            pcVar16 = (char *)((longlong)pcVar16 + 1);
          } while( true );
        }
        goto LAB_1400c9bc1;
      }
      ppppppuVar18 = (ulonglong ******)*local_148;
      if ((ppppppuVar18 != (ulonglong ******)0x0) && (local_100 != (ulonglong *******)0x0)) {
        if (*local_100 == ppppppuVar18) {
          pppppppuVar17 = (ulonglong *******)&local_100;
          pppppppuVar11 = local_100;
        }
        else {
          do {
            pppppppuVar17 = local_100;
            local_100 = (ulonglong *******)pppppppuVar17[3];
            if (local_100 == (ulonglong *******)0x0) goto LAB_1400c9b43;
          } while (*local_100 != ppppppuVar18);
          pppppppuVar17 = pppppppuVar17 + 3;
          pppppppuVar11 = local_100;
        }
        *pppppppuVar17 = pppppppuVar11[3];
        pppppppuVar11[3] = (ulonglong ******)local_78;
        uStack_70 = CONCAT44(uStack_70._4_4_,(int)uStack_70 + 1);
        local_78 = pppppppuVar11;
      }
LAB_1400c9b43:
      if ((((ulonglong)ppppppuVar14 & 0x4000000) == 0) && (local_148[9] != 0)) {
        FUN_14007c080((longlong)&local_c0,local_148[9]);
      }
    }
    else if (*(char *)((longlong)local_150 + 0x3f) == '\x02') {
      if (((ulonglong)ppppppuVar14 & 0x4000000) == 0) {
        local_d0 = 0;
        uStack_c8 = 0;
        local_e0 = 0;
        uStack_d8 = 0;
        local_f0 = 0;
        uStack_e8 = 0;
        local_f8 = &local_288;
        *(byte *)(local_150[8] + 6) = *(byte *)(local_150[8] + 6) & 0xdf;
        pcVar16 = (char *)local_150[8];
        pppppppuVar17 = &local_f8;
        FUN_140086490((longlong *)local_f8,(longlong)pcVar16,pppppppuVar17);
        if (local_258 == 0) {
          FUN_14007c190((longlong *)&local_c0,local_150[8]);
        }
        else {
          uVar7 = local_270;
          if (local_270 != 0) goto LAB_1400c9cd7;
        }
      }
    }
    else {
      local_80 = ppppppuVar14;
      if (((((byte)((ulonglong)ppppppuVar14 >> 0x1a) & 0x3f &
            ((ulonglong)ppppppuVar14 & 0x4000) == 0) == 0) &&
          (*(char *)((longlong)local_150 + 0x3f) != '\x01')) && (uVar12 = local_150[9], uVar12 != 0)
         ) {
        pppppppuVar17 = local_78;
        iVar8 = (int)uStack_70;
LAB_1400c9949:
        ppppppuVar14 = *(ulonglong *******)(uVar12 + 0x10);
        if (ppppppuVar14 != (ulonglong ******)0x0) {
          lVar15 = 0;
          do {
            bVar1 = *(byte *)((longlong)ppppppuVar14 + lVar15);
            if (bVar1 == pbVar10[lVar15]) {
              if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9982;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar10[lVar15]]) break;
            lVar15 = lVar15 + 1;
          } while( true );
        }
        goto LAB_1400c9940;
      }
LAB_1400c99b7:
      ppppppuVar14 = (ulonglong ******)*local_150;
      if (ppppppuVar14 != (ulonglong ******)0x0) {
        lVar15 = 0;
        do {
          bVar1 = pbVar10[lVar15];
          if (bVar1 == *(byte *)((longlong)ppppppuVar14 + lVar15)) {
            if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9a06;
          }
          else if ((&DAT_1400fd2b0)[bVar1] !=
                   (&DAT_1400fd2b0)[*(byte *)((longlong)ppppppuVar14 + lVar15)]) break;
          lVar15 = lVar15 + 1;
        } while( true );
      }
    }
    goto LAB_1400c9cae;
  }
  goto LAB_1400c9cd7;
code_r0x0001400c9ab7:
  bVar21 = local_68[0xc] != *(ulonglong *)(local_140 + 0x30);
  pppppppuVar17 =
       (ulonglong *******)CONCAT71(0x1400fd2,local_100 == (ulonglong *******)0x0 || bVar21);
  pppppppuVar11 = (ulonglong *******)0x0;
  pcVar16 = (char *)local_100;
  if (local_100 != (ulonglong *******)0x0 && !bVar21) {
    if (*local_100 == ppppppuVar18) {
      pppppppuVar17 = (ulonglong *******)&local_100;
    }
    else {
      do {
        pppppppuVar17 = (ulonglong *******)pcVar16;
        pcVar16 = (char *)pppppppuVar17[3];
        if ((ulonglong *******)pcVar16 == (ulonglong *******)0x0) goto LAB_1400c9bc1;
      } while (*(ulonglong *******)pcVar16 != ppppppuVar18);
      pppppppuVar17 = pppppppuVar17 + 3;
    }
    *pppppppuVar17 = *(ulonglong *******)((longlong)pcVar16 + 0x18);
    *(ulonglong ********)((longlong)pcVar16 + 0x18) = local_78;
    uStack_70 = CONCAT44(uStack_70._4_4_,(int)uStack_70 + 1);
    local_78 = (ulonglong *******)pcVar16;
  }
LAB_1400c9bc1:
  if (((ulonglong)ppppppuVar14 & 0x4000000) == 0) {
    uVar12 = FUN_1400cad40((ulonglong *)&local_288);
    uVar7 = (uint)uVar12;
    if (uVar7 != 0) goto LAB_1400c9cd7;
    FUN_1400cb410((longlong *)&local_c0,local_140);
    lVar15 = *(longlong *)(local_140 + 0x38);
    if (lVar15 != 0) {
      pppppppuVar17 = local_78;
      iVar8 = (int)uStack_70;
LAB_1400c9c43:
      ppppppuVar14 = *(ulonglong *******)(lVar15 + 0x18);
      if (ppppppuVar14 != (ulonglong ******)0x0) {
        lVar19 = 0;
        do {
          bVar1 = *(byte *)((longlong)ppppppuVar14 + lVar19);
          if (bVar1 == pbVar10[lVar19]) {
            if ((ulonglong)bVar1 == 0) goto code_r0x0001400c9c84;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar10[lVar19]]) break;
          lVar19 = lVar19 + 1;
        } while( true );
      }
      goto LAB_1400c9c3a;
    }
  }
  goto LAB_1400c9cae;
code_r0x0001400c9c84:
  if (local_100 != (ulonglong *******)0x0) {
    pppppppuVar11 = local_100;
    pppppppuVar20 = (ulonglong *******)&local_100;
    if (*local_100 != ppppppuVar14) {
      do {
        pppppppuVar20 = pppppppuVar11;
        pppppppuVar11 = (ulonglong *******)pppppppuVar20[3];
        if (pppppppuVar11 == (ulonglong *******)0x0) goto LAB_1400c9c3a;
      } while (*pppppppuVar11 != ppppppuVar14);
      pppppppuVar20 = pppppppuVar20 + 3;
    }
    *pppppppuVar20 = pppppppuVar11[3];
    pppppppuVar11[3] = (ulonglong ******)pppppppuVar17;
    iVar8 = iVar8 + 1;
    uStack_70 = CONCAT44(uStack_70._4_4_,iVar8);
    pppppppuVar17 = pppppppuVar11;
    local_78 = pppppppuVar11;
  }
LAB_1400c9c3a:
  lVar15 = *(longlong *)(lVar15 + 0x50);
  if (lVar15 == 0) goto LAB_1400c9cae;
  goto LAB_1400c9c43;
code_r0x0001400c9982:
  if (local_100 != (ulonglong *******)0x0) {
    pppppppuVar11 = (ulonglong *******)&local_100;
    pppppppuVar20 = local_100;
    if (*local_100 != ppppppuVar14) {
      do {
        pppppppuVar11 = pppppppuVar20;
        pppppppuVar20 = (ulonglong *******)pppppppuVar11[3];
        if (pppppppuVar20 == (ulonglong *******)0x0) goto LAB_1400c9940;
      } while (*pppppppuVar20 != ppppppuVar14);
      pppppppuVar11 = pppppppuVar11 + 3;
    }
    *pppppppuVar11 = pppppppuVar20[3];
    pppppppuVar20[3] = (ulonglong ******)pppppppuVar17;
    iVar8 = iVar8 + 1;
    uStack_70 = CONCAT44(uStack_70._4_4_,iVar8);
    pppppppuVar17 = pppppppuVar20;
    local_78 = pppppppuVar20;
  }
LAB_1400c9940:
  uVar12 = *(ulonglong *)(uVar12 + 8);
  if (uVar12 == 0) goto LAB_1400c99b7;
  goto LAB_1400c9949;
code_r0x0001400c9a06:
  local_68 = local_150;
  if (((ulonglong)local_80 & 0x4000000) == 0) {
    FUN_14007c460((longlong)&local_c0,(int *)local_150[4]);
    ppppppuVar14 = (ulonglong ******)*local_150;
  }
  if ((ppppppuVar14 != (ulonglong ******)0x0) && (local_100 != (ulonglong *******)0x0)) {
    if (*local_100 == ppppppuVar14) {
      pppppppuVar17 = (ulonglong *******)&local_100;
      pppppppuVar11 = local_100;
    }
    else {
      do {
        pppppppuVar17 = local_100;
        local_100 = (ulonglong *******)pppppppuVar17[3];
        if (local_100 == (ulonglong *******)0x0) goto LAB_1400c9cae;
      } while (*local_100 != ppppppuVar14);
      pppppppuVar17 = pppppppuVar17 + 3;
      pppppppuVar11 = local_100;
    }
    *pppppppuVar17 = pppppppuVar11[3];
    pppppppuVar11[3] = (ulonglong ******)local_78;
    uStack_70 = CONCAT44(uStack_70._4_4_,(int)uStack_70 + 1);
    local_78 = pppppppuVar11;
  }
LAB_1400c9cae:
  pcVar16 = (char *)&local_78;
  pppppppuVar11 = local_88;
  uVar13 = FUN_1400cb5f0(param_1,(longlong *)pcVar16,pppppppuVar9,local_88,1);
  uVar7 = (uint)uVar13;
  pppppppuVar17 = pppppppuVar9;
  if (uVar7 != 0) {
LAB_1400c9cd7:
    if (local_280 == 0) {
      *(uint *)((longlong)param_1 + 0x24) = uVar7;
      if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
        if (uVar7 == 0x204) {
          pcVar16 = "abort due to ROLLBACK";
        }
        else if (uVar7 == 0x65) {
          pcVar16 = "no more rows available";
        }
        else if (uVar7 == 100) {
          pcVar16 = "another row available";
        }
        else {
          uVar7 = uVar7 & 0xff;
          pcVar16 = "unknown error";
          if ((uVar7 < 0x1d) && ((0x1410004UL >> ((ulonglong)uVar7 & 0x3f) & 1) == 0)) {
            pcVar16 = (&PTR_s_not_an_error_1401084f0)[uVar7];
          }
        }
        pppppppuVar17 = (ulonglong *******)0xffffffffffffffff;
        pppppppuVar11 = (ulonglong *******)CONCAT71((int7)((ulonglong)pppppppuVar11 >> 8),1);
        FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar16,-1,'\x01',(undefined *)0x0);
      }
    }
    else {
      pppppppuVar17 = (ulonglong *******)param_3[1];
      pppppppuVar11 = (ulonglong *******)param_3[2];
      pcVar16 = &DAT_1400fd294;
      FUN_1400cbb20(param_1,"",(ulonglong *)pppppppuVar17,(ulonglong *)pppppppuVar11);
    }
  }
  FUN_1400cbc60((longlong *)&local_288,pcVar16,(longlong)pppppppuVar17,(longlong *)pppppppuVar11);
  pppppppuVar9 = local_78;
LAB_1400c9d9b:
  if (pppppppuVar9 == (ulonglong *******)0x0) {
    pppppppuVar2[0x3f] = local_90;
    return;
  }
  pppppppuVar17 = (ulonglong *******)pppppppuVar9[3];
  if (pppppppuVar2 != (ulonglong *******)0x0) {
    if (pppppppuVar2[0x60] != (ulonglong ******)0x0) {
      FUN_14001cf80((longlong)pppppppuVar2,(ulonglong)pppppppuVar9);
      pppppppuVar9 = pppppppuVar17;
      goto LAB_1400c9d9b;
    }
    if (pppppppuVar2[0x3e] <= pppppppuVar9) goto LAB_1400c9de0;
    if (pppppppuVar2[0x3c] <= pppppppuVar9) {
      *pppppppuVar9 = pppppppuVar2[0x3b];
      pppppppuVar2[0x3b] = (ulonglong ******)pppppppuVar9;
      pppppppuVar9 = pppppppuVar17;
      goto LAB_1400c9d9b;
    }
    if (pppppppuVar2[0x3d] <= pppppppuVar9) {
      *pppppppuVar9 = pppppppuVar2[0x39];
      pppppppuVar2[0x39] = (ulonglong ******)pppppppuVar9;
      pppppppuVar9 = pppppppuVar17;
      goto LAB_1400c9d9b;
    }
  }
LAB_1400c9de0:
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(pppppppuVar9);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pppppppuVar9);
  pppppppuVar9 = pppppppuVar17;
  goto LAB_1400c9d9b;
}

