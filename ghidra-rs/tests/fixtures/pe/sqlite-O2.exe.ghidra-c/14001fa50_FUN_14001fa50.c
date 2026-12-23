
undefined8
FUN_14001fa50(longlong param_1,undefined8 *param_2,undefined8 param_3,undefined1 (*param_4) [16])

{
  ulonglong uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  undefined1 (*pauVar6) [16];
  undefined1 (*pauVar7) [16];
  uint uVar8;
  longlong lVar9;
  undefined1 *puVar10;
  byte *pbVar11;
  double dVar12;
  char *pcVar13;
  undefined8 in_stack_fffffffffffffdb0;
  undefined4 uVar14;
  byte local_238 [504];
  
  uVar2 = (uint)((ulonglong)in_stack_fffffffffffffdb0 >> 0x20);
  iVar3 = *(int *)(param_1 + 8);
  uVar1 = (longlong)iVar3 + 2;
  pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar1);
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    return 0xc0a;
  }
  FUN_1400d1de0(pauVar5,0,uVar1);
  pauVar6 = DAT_14011e958;
  if (DAT_14011e958 == (undefined1 (*) [16])0x0) {
    uVar1 = (longlong)iVar3 * 2;
    pauVar6 = (undefined1 (*) [16])FUN_140002c10(uVar1);
    if (pauVar6 == (undefined1 (*) [16])0x0) goto LAB_140020082;
    FUN_1400d1de0(pauVar6,0,uVar1);
    iVar4 = (*(code *)PTR_GetTempPathW_14011c308)(iVar3);
    if (iVar4 == 0) {
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(pauVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar6);
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(pauVar5);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar5);
      uVar2 = (*(code *)PTR_GetLastError_14011c278)();
      local_238[0] = 0;
      pbVar11 = local_238;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar11);
      while ((0xd < *pbVar11 || ((0x2401U >> (*pbVar11 & 0x1f) & 1) == 0))) {
        pbVar11 = pbVar11 + 1;
      }
      *pbVar11 = 0;
      FUN_140005f90(0x190a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                    2.33327441904987e-319,(ulonglong)uVar2);
      return 0x190a;
    }
    lVar9 = (ulonglong)uVar2 << 0x20;
    iVar4 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)(0xfde9,0,pauVar6,0xffffffff,0,lVar9,0,0);
    uVar14 = (undefined4)((ulonglong)lVar9 >> 0x20);
    if (iVar4 != 0) {
      pauVar7 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar4);
      if (pauVar7 != (undefined1 (*) [16])0x0) {
        FUN_1400d1de0(pauVar7,0,(longlong)iVar4);
        iVar4 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                          (0xfde9,0,pauVar6,0xffffffff,pauVar7,CONCAT44(uVar14,iVar4),0,0);
        if (iVar4 != 0) {
          param_4 = pauVar7;
          FUN_140005f30(iVar3,(longlong)pauVar5,(undefined1 (*) [16])&DAT_1400fd3c2,(double)pauVar7)
          ;
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(pauVar7);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pauVar7);
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(pauVar6);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pauVar6);
          goto LAB_14001fcc7;
        }
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(pauVar7);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar7);
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(pauVar6);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar6);
LAB_140020082:
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(pauVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar5);
    return 0xc0a;
  }
  uVar2 = FUN_1400d1d60((longlong)DAT_14011e958);
  uVar8 = uVar2 & 0x3fffffff;
  if (uVar8 != 0) {
    if ((pauVar6[-1][(ulonglong)(uVar2 & 0x3fffffff) + 0xf] != '/') &&
       (pauVar6[-1][(ulonglong)(uVar2 & 0x3fffffff) + 0xf] != '\\')) {
      uVar8 = uVar8 + 1;
    }
    if (iVar3 + -0x16 < (int)uVar8) {
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(pauVar5);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)();
      local_238[0] = 0;
      pbVar11 = local_238;
      FUN_14001f4e0(0,500,(longlong)pbVar11);
      while ((0xd < *pbVar11 || ((0x2401U >> (*pbVar11 & 0x1f) & 1) == 0))) {
        pbVar11 = pbVar11 + 1;
      }
      *pbVar11 = 0;
      dVar12 = 2.32838316915604e-319;
      goto LAB_14001fe5d;
    }
    FUN_140005f30(iVar3,(longlong)pauVar5,(undefined1 (*) [16])&DAT_1400fd3c2,(double)pauVar6);
    param_4 = pauVar6;
  }
LAB_14001fcc7:
  uVar2 = FUN_1400d1d60((longlong)pauVar5);
  if ((uVar2 & 0x3fffffff) == 0) {
LAB_14001fdc2:
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(pauVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    local_238[0] = 0;
    pbVar11 = local_238;
    FUN_14001f4e0(0,500,(longlong)pbVar11);
    while ((0xd < *pbVar11 || ((0x2401U >> (*pbVar11 & 0x1f) & 1) == 0))) {
      pbVar11 = pbVar11 + 1;
    }
    *pbVar11 = 0;
    dVar12 = 2.33574474727908e-319;
  }
  else {
    if ((pauVar5[-1][(ulonglong)(uVar2 & 0x3fffffff) + 0xf] != '/') &&
       (pauVar5[-1][(ulonglong)(uVar2 & 0x3fffffff) + 0xf] != '\\')) {
      lVar9 = (ulonglong)(uVar2 & 0x3fffffff) + 1;
      if (iVar3 + -0x15 <= (int)lVar9) goto LAB_14001fdc2;
      (*pauVar5)[uVar2 & 0x3fffffff] = 0x5c;
      (*pauVar5)[lVar9] = 0;
    }
    uVar2 = FUN_1400d1d60((longlong)pauVar5);
    if ((int)((uVar2 & 0x3fffffff) + 0x16) <= iVar3) {
      pcVar13 = "etilqs_";
      FUN_140005f30((iVar3 - (uVar2 & 0x3fffffff)) + -0xe,
                    (longlong)(*pauVar5 + (uVar2 & 0x3fffffff)),(undefined1 (*) [16])"etilqs_",
                    (double)param_4);
      uVar2 = FUN_1400d1d60((longlong)pauVar5);
      puVar10 = *pauVar5 + (uVar2 & 0x3fffffff);
      FUN_140006080(0xf,(longlong)puVar10,(longlong *)pcVar13,(longlong)param_4);
      for (lVar9 = 2;
          puVar10[lVar9 + -2] =
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
               [(byte)puVar10[lVar9 + -2] % 0x3e], lVar9 != 0x10; lVar9 = lVar9 + 2) {
        puVar10[lVar9 + -1] =
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
             [(byte)puVar10[lVar9 + -1] % 0x3e];
      }
      *(undefined2 *)(puVar10 + 0xf) = 0;
      *param_2 = pauVar5;
      return 0;
    }
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(pauVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    local_238[0] = 0;
    pbVar11 = local_238;
    FUN_14001f4e0(0,500,(longlong)pbVar11);
    while ((0xd < *pbVar11 || ((0x2401U >> (*pbVar11 & 0x1f) & 1) == 0))) {
      pbVar11 = pbVar11 + 1;
    }
    *pbVar11 = 0;
    dVar12 = 2.33663406544159e-319;
  }
LAB_14001fe5d:
  FUN_140005f90(1,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar12,0);
  return 1;
}

