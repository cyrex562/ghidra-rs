
undefined8 FUN_140007c00(longlong param_1,byte *param_2,int param_3,longlong param_4)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  int iVar4;
  uint uVar5;
  undefined1 (*pauVar6) [16];
  undefined1 (*pauVar7) [16];
  byte *pbVar8;
  double dVar9;
  longlong lVar10;
  undefined8 uVar11;
  ulonglong in_stack_fffffffffffffda0;
  ulonglong uVar12;
  undefined4 uVar13;
  byte local_248 [504];
  longlong local_50;
  longlong local_48;
  
  if ((*param_2 == 0x2f) &&
     (((((&DAT_1400fd560)[param_2[1]] & 2) != 0 && (param_2[2] == 0x3a)) ||
      ((param_2[1] == 0x5c &&
       (((param_2[2] == 0x5c && (param_2[3] == 0x3f)) && (param_2[4] == 0x5c)))))))) {
    param_2 = param_2 + 1;
  }
  if (DAT_14011e950 != 0.0) {
    bVar1 = *param_2;
    if (((bVar1 != 0x2f) && (bVar1 != 0x5c)) &&
       ((((&DAT_1400fd560)[bVar1] & 2) == 0 || (param_2[1] != 0x3a)))) {
      iVar4 = *(int *)(param_1 + 8);
      if (param_3 < *(int *)(param_1 + 8)) {
        iVar4 = param_3;
      }
      FUN_140005f30(iVar4,param_4,(undefined1 (*) [16])"%s%c%s",DAT_14011e950);
      return 0;
    }
  }
  uVar12 = in_stack_fffffffffffffda0 & 0xffffffff00000000;
  iVar4 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,param_2,0xffffffff,0,uVar12);
  uVar13 = (undefined4)(uVar12 >> 0x20);
  uVar11 = 0xc0a;
  if (iVar4 == 0) {
    return 0xc0a;
  }
  local_50 = param_4;
  local_48 = param_1;
  pauVar6 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar4 * 2);
  if (pauVar6 == (undefined1 (*) [16])0x0) {
    return 0xc0a;
  }
  FUN_1400d1de0(pauVar6,0,(longlong)iVar4 * 2);
  uVar12 = CONCAT44(uVar13,iVar4);
  iVar4 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,param_2,0xffffffff,pauVar6,uVar12);
  if (iVar4 == 0) {
LAB_140007eb8:
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(pauVar6);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar6);
  }
  else {
    iVar4 = (*(code *)PTR_GetFullPathNameW_14011c260)(pauVar6,0,0,0);
    if (iVar4 == 0) {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(pauVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar6);
      uVar5 = (*(code *)PTR_GetLastError_14011c278)();
      local_248[0] = 0;
      pbVar8 = local_248;
      FUN_14001f4e0(uVar5,500,(longlong)pbVar8);
      while ((0xd < *pbVar8 || ((0x2401U >> (*pbVar8 & 0x1f) & 1) == 0))) {
        pbVar8 = pbVar8 + 1;
      }
      *pbVar8 = 0;
      dVar9 = 2.37368898887968e-319;
    }
    else {
      uVar2 = (ulonglong)(iVar4 + 3) * 2;
      pauVar7 = (undefined1 (*) [16])FUN_140002c10(uVar2);
      if (pauVar7 == (undefined1 (*) [16])0x0) goto LAB_140007eb8;
      FUN_1400d1de0(pauVar7,0,uVar2);
      iVar4 = (*(code *)PTR_GetFullPathNameW_14011c260)(pauVar6,(ulonglong)(iVar4 + 3),pauVar7,0);
      if (iVar4 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(pauVar6);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar6);
        uVar12 = uVar12 & 0xffffffff00000000;
        pauVar6 = (undefined1 (*) [16])0x0;
        iVar4 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                          (0xfde9,0,pauVar7,0xffffffff,0,uVar12,0,0);
        lVar3 = local_50;
        uVar13 = (undefined4)(uVar12 >> 0x20);
        if (iVar4 == 0) {
          lVar10 = local_48;
        }
        else {
          pauVar6 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar4);
          lVar10 = local_48;
          if (pauVar6 == (undefined1 (*) [16])0x0) {
            pauVar6 = (undefined1 (*) [16])0x0;
          }
          else {
            FUN_1400d1de0(pauVar6,0,(longlong)iVar4);
            iVar4 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                              (0xfde9,0,pauVar7,0xffffffff,pauVar6,CONCAT44(uVar13,iVar4),0,0);
            if (iVar4 == 0) {
              if (DAT_14011ca28 != 0) {
                iVar4 = (*DAT_14011ca60)(pauVar6);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(pauVar6);
              pauVar6 = (undefined1 (*) [16])0x0;
            }
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(pauVar7);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar7);
        if (pauVar6 == (undefined1 (*) [16])0x0) {
          return 0xc0a;
        }
        iVar4 = *(int *)(lVar10 + 8);
        if (param_3 < *(int *)(lVar10 + 8)) {
          iVar4 = param_3;
        }
        FUN_140005f30(iVar4,lVar3,(undefined1 (*) [16])&DAT_1400fd3c2,(double)pauVar6);
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(pauVar6);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar6);
        return 0;
      }
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(pauVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar6);
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(pauVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar7);
      uVar5 = (*(code *)PTR_GetLastError_14011c278)();
      local_248[0] = 0;
      pbVar8 = local_248;
      FUN_14001f4e0(uVar5,500,(longlong)pbVar8);
      while ((0xd < *pbVar8 || ((0x2401U >> (*pbVar8 & 0x1f) & 1) == 0))) {
        pbVar8 = pbVar8 + 1;
      }
      *pbVar8 = 0;
      dVar9 = 2.37433127421928e-319;
    }
    uVar11 = 0x30e;
    FUN_140005f90(0x30e,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar9,(ulonglong)uVar5
                 );
  }
  return uVar11;
}

