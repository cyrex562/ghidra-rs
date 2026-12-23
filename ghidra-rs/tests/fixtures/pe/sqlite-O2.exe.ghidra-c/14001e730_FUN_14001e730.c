
ulonglong FUN_14001e730(longlong param_1,uint param_2,undefined1 (*param_3) [16],
                       undefined1 (*param_4) [16],longlong *param_5)

{
  byte bVar1;
  longlong lVar2;
  longlong lVar3;
  int iVar4;
  uint uVar5;
  undefined4 uVar6;
  int iVar7;
  longlong *plVar8;
  ulonglong uVar9;
  undefined8 uVar10;
  undefined8 *puVar11;
  undefined1 (*pauVar12) [16];
  byte *pbVar13;
  longlong lVar14;
  longlong lVar15;
  ulonglong *puVar16;
  int iVar17;
  undefined1 (*pauVar18) [16];
  uint uVar19;
  ulonglong uVar20;
  int iVar21;
  bool bVar22;
  ulonglong local_248;
  undefined8 uStack_240;
  undefined8 local_238;
  undefined8 uStack_230;
  int local_54;
  ulonglong local_50;
  int local_48;
  int local_44;
  
  iVar7 = (int)param_4;
  iVar4 = (int)param_3;
  plVar8 = *(longlong **)(param_1 + 0x28);
  if (plVar8 == (longlong *)0x0) {
    puVar11 = (undefined8 *)FUN_140002c10(0x18);
    if (puVar11 == (undefined8 *)0x0) {
      return 0xc0a;
    }
    *puVar11 = 0;
    puVar11[1] = 0;
    puVar11[2] = 0;
    local_44 = iVar4;
    local_48 = iVar7;
    if (*(longlong *)(param_1 + 0x30) == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = FUN_1400d1d60(*(longlong *)(param_1 + 0x30));
      uVar5 = uVar5 & 0x3fffffff;
    }
    pauVar12 = (undefined1 (*) [16])FUN_140002c10((ulonglong)(uVar5 + 0xb1));
    if (pauVar12 == (undefined1 (*) [16])0x0) {
      if (DAT_14011ca28 != 0) {
        iVar7 = (*DAT_14011ca60)(puVar11);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar11);
      return 0xc0a;
    }
    FUN_1400d1de0(pauVar12,0,(ulonglong)(uVar5 + 0xb1));
    *(undefined1 (**) [16])(*pauVar12 + 8) = pauVar12 + 10;
    FUN_140005f30(uVar5 + 0xf,(longlong)(pauVar12 + 10),(undefined1 (*) [16])"%s-shm",
                  *(double *)(param_1 + 0x30));
    iVar4 = local_44;
    if (DAT_14011ea80 != (undefined1 (*) [16])0x0) {
      pauVar18 = DAT_14011ea80;
LAB_14001e92a:
      param_3 = *(undefined1 (**) [16])(*pauVar18 + 8);
      param_4 = (undefined1 (*) [16])0x0;
      do {
        bVar1 = (*param_4)[(longlong)*param_3];
        if (bVar1 == (*param_4)[*(longlong *)(*pauVar12 + 8)]) {
          if ((ulonglong)bVar1 == 0) {
            if (DAT_14011ca28 != 0) {
              iVar7 = (*DAT_14011ca60)(pauVar12);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(pauVar12);
            uVar9 = 0;
            pauVar12 = pauVar18;
            goto LAB_14001eb60;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] !=
                 (&DAT_1400fd2b0)[(byte)(*param_4)[*(longlong *)(*pauVar12 + 8)]])
        goto LAB_14001e968;
        param_4 = (undefined1 (*) [16])(*param_4 + 1);
      } while( true );
    }
LAB_14001e974:
    local_54 = 0;
    *(undefined8 *)pauVar12[2] = 0xffffffffffffffff;
    *(undefined1 (**) [16])(pauVar12[9] + 8) = DAT_14011ea80;
    DAT_14011ea80 = pauVar12;
    if (DAT_14011ca2c != '\0') {
      *(undefined8 *)*pauVar12 = 8;
    }
    param_3 = pauVar12 + 1;
    pbVar13 = (byte *)FUN_14001c3f0(*(longlong *)(param_1 + 0x30),"readonly_shm");
    if (pbVar13 == (byte *)0x0) {
LAB_14001e9d4:
      param_4 = (undefined1 (*) [16])0x80006;
    }
    else {
      bVar22 = FUN_14001c5d0(pbVar13,'\0');
      param_4 = (undefined1 (*) [16])0x80001;
      if (!bVar22) goto LAB_14001e9d4;
    }
    uVar10 = FUN_140006f00(*(longlong *)(param_1 + 8),*(longlong *)(*pauVar12 + 8),
                           (undefined8 *)param_3,param_4,&local_54);
    if ((int)uVar10 == 0) {
      if (local_54 == 1) {
        pauVar12[7][8] = 1;
      }
      uVar9 = FUN_1400200d0((longlong)pauVar12);
      iVar7 = (int)uVar9;
      if ((iVar7 != 0x508) && (iVar7 != 0)) {
        local_50 = CONCAT44(local_50._4_4_,iVar7);
        goto LAB_14001eaa1;
      }
LAB_14001eb60:
      *puVar11 = pauVar12;
      *(int *)(pauVar12[8] + 0xc) = *(int *)(pauVar12[8] + 0xc) + 1;
      *(undefined8 **)(param_1 + 0x28) = puVar11;
      puVar11[1] = *(undefined8 *)pauVar12[9];
      *(undefined8 **)pauVar12[9] = puVar11;
      iVar7 = local_48;
      iVar17 = (int)uVar9;
    }
    else {
      local_50 = CONCAT44(local_50._4_4_,(int)uVar10);
      uVar5 = (*(code *)PTR_GetLastError_14011c278)();
      local_248 = local_248 & 0xffffffffffffff00;
      puVar16 = &local_248;
      FUN_14001f4e0(uVar5,500,(longlong)puVar16);
      uVar6 = (int)local_50;
      while ((0xd < (byte)*puVar16 || ((0x2401U >> ((byte)*puVar16 & 0x1f) & 1) == 0))) {
        puVar16 = (ulonglong *)((longlong)puVar16 + 1);
      }
      *(byte *)puVar16 = 0;
      FUN_140005f90(uVar6,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                    2.28969782908667e-319,(ulonglong)uVar5);
      iVar4 = local_44;
LAB_14001eaa1:
      iVar7 = local_48;
      uStack_230 = 0;
      local_248 = 0;
      uStack_240 = 0;
      local_238 = 0x80;
      param_3 = (undefined1 (*) [16])0x1;
      param_4 = (undefined1 (*) [16])0x0;
      iVar17 = (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)pauVar12[2]);
      if (iVar17 == 0) {
        uVar6 = (*(code *)PTR_GetLastError_14011c278)();
        *(undefined4 *)(pauVar12[8] + 8) = uVar6;
      }
      FUN_140020300(*(longlong *)(param_1 + 8),0);
      if (DAT_14011ca28 != 0) {
        iVar17 = (*DAT_14011ca60)(puVar11);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar11);
      uVar9 = local_50 & 0xffffffff;
      iVar17 = (int)local_50;
    }
    if (iVar17 != 0) {
      return uVar9;
    }
    plVar8 = *(longlong **)(param_1 + 0x28);
  }
  lVar2 = *plVar8;
  if (*(char *)(lVar2 + 0x79) != '\0') {
    uVar9 = FUN_1400200d0(lVar2);
    uVar20 = uVar9 & 0xffffffff;
    local_44 = iVar4;
    if ((int)uVar9 != 0) goto LAB_14001ecee;
    *(undefined1 *)(lVar2 + 0x79) = 0;
  }
  uVar20 = 0;
  local_44 = iVar4;
  if ((int)param_2 < *(int *)(lVar2 + 0x74)) goto LAB_14001ecee;
  *(int *)(lVar2 + 0x70) = iVar4;
  lVar14 = *(longlong *)(lVar2 + 0x20);
  local_50 = (ulonglong)param_2;
  local_48 = iVar7;
  iVar4 = (*(code *)PTR_GetFileSize_14011c230)(lVar14,&local_54);
  iVar7 = local_54;
  if ((iVar4 == -1) && (uVar5 = (*(code *)PTR_GetLastError_14011c278)(), uVar5 != 0)) {
    *(uint *)(lVar2 + 0x30) = uVar5;
    local_248 = local_248 & 0xffffffffffffff00;
    puVar16 = &local_248;
    FUN_14001f4e0(uVar5,500,(longlong)puVar16);
    param_2 = (uint)local_50;
    while ((0xd < (byte)*puVar16 || ((0x2401U >> ((byte)*puVar16 & 0x1f) & 1) == 0))) {
      puVar16 = (ulonglong *)((longlong)puVar16 + 1);
    }
    *(byte *)puVar16 = 0;
    puVar16 = &local_248;
    FUN_140005f90(0x70a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.24676352446307e-319,
                  (ulonglong)uVar5);
    uVar5 = (*(code *)PTR_GetLastError_14011c278)();
    local_248 = local_248 & 0xffffffffffffff00;
    FUN_14001f4e0(uVar5,500,(longlong)puVar16);
    while ((0xd < (byte)*puVar16 || ((0x2401U >> ((byte)*puVar16 & 0x1f) & 1) == 0))) {
      puVar16 = (ulonglong *)((longlong)puVar16 + 1);
    }
    *(byte *)puVar16 = 0;
    uVar20 = 0x130a;
    FUN_140005f90(0x130a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.30288938183063e-319
                  ,(ulonglong)uVar5);
    goto LAB_14001ecee;
  }
  iVar21 = (int)local_50 + 1;
  iVar17 = iVar21 * local_44;
  uVar9 = (ulonglong)iVar17;
  if (CONCAT44(iVar7,iVar4) < (longlong)uVar9) {
    if (local_48 != 0) {
      lVar14 = lVar2 + 0x10;
      uVar10 = FUN_14001d8b0(lVar14,uVar9);
      if ((int)uVar10 == 0) goto LAB_14001e892;
      uVar5 = (*(code *)PTR_GetLastError_14011c278)();
      uVar20 = 0x130a;
      FUN_14001f420(0x130a,uVar5,"winShmMap2",*(undefined8 *)(param_1 + 0x30),0xb622);
    }
  }
  else {
LAB_14001e892:
    lVar15 = *(longlong *)(lVar2 + 0x80);
    uVar10 = FUN_1400020d0(lVar14,uVar9,(longlong *)param_3,(longlong)param_4);
    uVar20 = 0xc0a;
    if ((int)uVar10 == 0) {
      lVar14 = FUN_140002de0(lVar15,(longlong)iVar21 << 4);
      param_2 = (uint)local_50;
      if (lVar14 != 0) {
        *(longlong *)(lVar2 + 0x80) = lVar14;
        bVar22 = *(char *)(lVar2 + 0x78) == '\0';
        uVar20 = 0;
        if (*(int *)(lVar2 + 0x74) <= (int)param_2) {
          local_48 = (uint)bVar22 * 2 + 4;
          do {
            lVar14 = (*(code *)PTR_CreateFileMappingW_14011c0b0)
                               (*(undefined8 *)(lVar2 + 0x20),0,bVar22 * '\x02' + '\x02',0,iVar17,0)
            ;
            if ((lVar14 == 0) ||
               (uVar19 = *(int *)(lVar2 + 0x74) * local_44, uVar5 = uVar19 % DAT_14011e988,
               lVar15 = (*(code *)PTR_MapViewOfFile_14011c4a0)
                                  (lVar14,local_48,0,uVar19 - uVar5,
                                   (longlong)(int)(uVar5 + local_44)), lVar15 == 0)) {
              uVar5 = (*(code *)PTR_GetLastError_14011c278)();
              *(uint *)(lVar2 + 0x88) = uVar5;
              local_248 = local_248 & 0xffffffffffffff00;
              puVar16 = &local_248;
              FUN_14001f4e0(uVar5,500,(longlong)puVar16);
              while ((0xd < (byte)*puVar16 || ((0x2401U >> ((byte)*puVar16 & 0x1f) & 1) == 0))) {
                puVar16 = (ulonglong *)((longlong)puVar16 + 1);
              }
              *(byte *)puVar16 = 0;
              uVar20 = 0x150a;
              FUN_140005f90(0x150a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                            2.30654546760986e-319,(ulonglong)uVar5);
              if (lVar14 != 0) {
                (*(code *)PTR_CloseHandle_14011c050)(lVar14);
              }
              break;
            }
            lVar3 = *(longlong *)(lVar2 + 0x80);
            iVar7 = *(int *)(lVar2 + 0x74);
            *(longlong *)(lVar3 + 8 + (longlong)iVar7 * 0x10) = lVar15;
            *(longlong *)(lVar3 + (longlong)iVar7 * 0x10) = lVar14;
            *(int *)(lVar2 + 0x74) = iVar7 + 1;
            uVar20 = 0;
          } while (iVar7 < (int)param_2);
        }
      }
      goto LAB_14001ecee;
    }
  }
  param_2 = (uint)local_50;
LAB_14001ecee:
  if ((int)param_2 < *(int *)(lVar2 + 0x74)) {
    lVar14 = (longlong)(int)((local_44 * param_2) % DAT_14011e988) +
             *(longlong *)(*(longlong *)(lVar2 + 0x80) + 8 + (longlong)(int)param_2 * 0x10);
  }
  else {
    lVar14 = 0;
  }
  *param_5 = lVar14;
  uVar5 = 8;
  if (*(char *)(lVar2 + 0x78) == '\0') {
    uVar5 = (uint)uVar20;
  }
  uVar9 = (ulonglong)uVar5;
  if ((uint)uVar20 != 0) {
    uVar9 = uVar20;
  }
  return uVar9;
LAB_14001e968:
  pauVar18 = *(undefined1 (**) [16])(pauVar18[9] + 8);
  if (pauVar18 == (undefined1 (*) [16])0x0) goto LAB_14001e974;
  goto LAB_14001e92a;
}

