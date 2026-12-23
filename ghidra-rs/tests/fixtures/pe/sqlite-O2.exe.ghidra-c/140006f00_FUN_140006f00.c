
undefined8
FUN_140006f00(longlong param_1,longlong param_2,undefined8 *param_3,undefined1 (*param_4) [16],
             int *param_5)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined1 (*pauVar7) [16];
  byte *pbVar8;
  longlong lVar9;
  undefined8 uVar10;
  undefined *puVar11;
  undefined1 (*pauVar12) [16];
  undefined4 uVar13;
  ulonglong *puVar14;
  int iVar15;
  uint uVar16;
  undefined4 uVar17;
  undefined8 in_stack_fffffffffffffd60;
  undefined4 uVar19;
  undefined4 uVar20;
  undefined8 uVar18;
  ulonglong local_288 [4];
  undefined4 local_268;
  ulonglong local_88;
  longlong local_80;
  longlong local_78;
  int local_6c;
  uint local_68;
  undefined4 local_64;
  longlong local_60;
  longlong local_58;
  longlong local_50;
  uint local_44;
  
  uVar6 = (uint)((ulonglong)in_stack_fffffffffffffd60 >> 0x20);
  local_80 = 0;
  param_3[2] = 0;
  param_3[3] = 0;
  param_3[10] = 0;
  param_3[0xb] = 0;
  param_3[8] = 0;
  param_3[9] = 0;
  param_3[6] = 0;
  param_3[7] = 0;
  param_3[4] = 0;
  param_3[5] = 0;
  *param_3 = 0;
  param_3[1] = 0;
  param_3[2] = 0xffffffffffffffff;
  if (param_2 == 0) {
    uVar10 = FUN_14001fa50(param_1,&local_80,param_3,param_4);
    if ((int)uVar10 != 0) {
      return uVar10;
    }
    local_78 = local_80;
  }
  else {
    local_78 = param_2;
  }
  lVar2 = local_80;
  lVar9 = (ulonglong)uVar6 << 0x20;
  local_50 = param_1;
  iVar5 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,local_78,0xffffffff,0,lVar9);
  uVar19 = (undefined4)((ulonglong)lVar9 >> 0x20);
  if (iVar5 == 0) {
LAB_14000710c:
    if (lVar2 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar5 = (*DAT_14011ca60)(lVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar2);
    }
    return 0xc0a;
  }
  pauVar7 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar5 * 2);
  if (pauVar7 == (undefined1 (*) [16])0x0) goto LAB_14000710c;
  FUN_1400d1de0(pauVar7,0,(longlong)iVar5 * 2);
  uVar10 = CONCAT44(uVar19,iVar5);
  pauVar12 = pauVar7;
  iVar5 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,local_78,0xffffffff,pauVar7,uVar10);
  if (iVar5 == 0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(pauVar7);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar7);
    goto LAB_14000710c;
  }
  local_44 = (uint)param_4;
  local_288[2] = 0;
  local_288[3] = 0;
  local_288[0] = 0;
  local_288[1] = 0;
  local_268 = 0;
  local_60 = lVar2;
  iVar5 = (*(code *)PTR_GetFileAttributesExW_14011c218)(pauVar7,0,local_288);
  uVar20 = (undefined4)((ulonglong)uVar10 >> 0x20);
  uVar19 = (undefined4)((ulonglong)pauVar12 >> 0x20);
  if (iVar5 == 0) {
    iVar5 = 1;
    do {
      iVar15 = (*(code *)PTR_GetLastError_14011c278)();
      uVar20 = (undefined4)((ulonglong)uVar10 >> 0x20);
      uVar19 = (undefined4)((ulonglong)pauVar12 >> 0x20);
      if ((DAT_14011cc08 <= iVar5 + -1) ||
         ((((0x3b < iVar15 - 5U ||
            ((0x804000018000001U >> ((ulonglong)(iVar15 - 5U) & 0x3f) & 1) == 0)) &&
           (iVar15 != 0x4cf)) && (iVar15 != 0x79)))) goto LAB_1400071d7;
      (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar5);
      iVar15 = (*(code *)PTR_GetFileAttributesExW_14011c218)(pauVar7,0,local_288);
      uVar20 = (undefined4)((ulonglong)uVar10 >> 0x20);
      uVar19 = (undefined4)((ulonglong)pauVar12 >> 0x20);
      iVar5 = iVar5 + 1;
    } while (iVar15 == 0);
  }
  if (((int)local_288[0] != -1) && ((local_288[0] & 0x10) != 0)) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(pauVar7);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar7);
    lVar2 = local_60;
    if (local_60 == 0) {
      return 0x20e;
    }
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(local_60);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar2);
    return 0x20e;
  }
LAB_1400071d7:
  uVar6 = local_44;
  local_88 = (ulonglong)(local_44 & 2);
  iVar5 = ((local_44 & 2) - 4) * 0x20000000;
  uVar16 = 1;
  if ((local_44 & 0x10) == 0) {
    uVar16 = 4 - ((local_44 & 4) == 0);
  }
  local_58 = param_2;
  pbVar8 = (byte *)FUN_14001c3f0(param_2,"exclusive");
  if (pbVar8 != (byte *)0x0) {
    bVar4 = FUN_14001c5d0(pbVar8,'\0');
    uVar17 = 0;
    if (bVar4) goto LAB_14000723e;
  }
  uVar17 = 3;
LAB_14000723e:
  uVar13 = 0x4000102;
  if ((uVar6 & 8) == 0) {
    uVar13 = 0x80;
  }
  uVar10 = CONCAT44(uVar19,uVar16);
  uVar18 = CONCAT44(uVar20,uVar13);
  iVar15 = 0;
  lVar9 = (*(code *)PTR_CreateFileW_14011c080)(pauVar7,iVar5,uVar17,0,uVar10,uVar18,0);
  lVar2 = local_58;
  pauVar12 = (undefined1 (*) [16])(ulonglong)uVar16;
  if (lVar9 == -1) {
    local_6c = iVar5;
    local_68 = uVar16;
    local_64 = uVar17;
    do {
      uVar19 = (undefined4)((ulonglong)uVar10 >> 0x20);
      uVar20 = (undefined4)((ulonglong)uVar18 >> 0x20);
      if ((local_44 & 2) != 0) {
        local_288[0] = local_288[0] & 0xffffffff00000000;
        if (DAT_14011ea70 != (code *)0x0) {
          (*DAT_14011ea70)();
        }
        uVar10 = FUN_1400078e0(pauVar12,lVar2,2,(uint *)local_288);
        if (DAT_14011ea78 != (code *)0x0) {
          (*DAT_14011ea78)();
        }
        if (((int)uVar10 != 0) || ((int)local_288[0] == 0)) goto LAB_140007405;
        uVar6 = 0;
LAB_1400074cc:
        if (iVar15 == 0) goto LAB_140007516;
        lVar9 = -1;
        bVar4 = true;
        goto LAB_1400074da;
      }
LAB_140007405:
      uVar6 = (*(code *)PTR_GetLastError_14011c278)();
      if ((DAT_14011cc08 <= iVar15) ||
         ((((0x3b < uVar6 - 5 || ((0x804000018000001U >> ((ulonglong)(uVar6 - 5) & 0x3f) & 1) == 0))
           && (uVar6 != 0x4cf)) && (uVar6 != 0x79)))) goto LAB_1400074cc;
      iVar15 = iVar15 + 1;
      (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar15);
      uVar18 = CONCAT44(uVar20,uVar13);
      uVar10 = CONCAT44(uVar19,local_68);
      uVar6 = 0;
      pauVar12 = pauVar7;
      lVar9 = (*(code *)PTR_CreateFileW_14011c080)(pauVar7,local_6c,local_64,0,uVar10,uVar18,0);
    } while (lVar9 == -1);
    bVar4 = false;
LAB_1400074da:
    FUN_140005f90(0x1b,(undefined1 (*) [16])"delayed %dms for lock/sharing conflict at line %d",
                  (double)(ulonglong)(uint)(((iVar15 + 1) * iVar15 * DAT_14011cc0c) / 2),0xb9df);
    if (bVar4) {
LAB_140007516:
      lVar2 = local_58;
      if (DAT_14011ca28 != 0) {
        iVar5 = (*DAT_14011ca60)(pauVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar7);
      uVar16 = local_44;
      lVar9 = local_60;
      if (local_60 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar5 = (*DAT_14011ca60)(local_60);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar9);
      }
      if ((uVar16 & 0x12) == 2) {
        uVar10 = FUN_140006f00(local_50,lVar2,param_3,
                               (undefined1 (*) [16])(ulonglong)(uVar16 & 0xffffffe8 | 1),param_5);
        return uVar10;
      }
      *(uint *)(param_3 + 4) = uVar6;
      local_288[0] = local_288[0] & 0xffffffffffffff00;
      puVar14 = local_288;
      FUN_14001f4e0(uVar6,500,(longlong)puVar14);
      while ((0xd < (byte)*puVar14 || ((0x2401U >> ((byte)*puVar14 & 0x1f) & 1) == 0))) {
        puVar14 = (ulonglong *)((longlong)puVar14 + 1);
      }
      *(byte *)puVar14 = 0;
      FUN_140005f90(0xe,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.35165366107517e-319,
                    (ulonglong)uVar6);
      FUN_140005f90(0xe,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300934266133e-314,0xb9ef
                   );
      return 0xe;
    }
  }
  uVar6 = local_44;
  lVar3 = local_58;
  lVar2 = local_60;
  if (param_5 != (int *)0x0) {
    *param_5 = 2 - (uint)((int)local_88 == 0);
  }
  puVar1 = *(undefined8 **)(local_50 + 0x20);
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(pauVar7);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar7);
  if (lVar2 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(lVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar2);
  }
  if (puVar1 == (undefined8 *)0x0) {
    puVar11 = &DAT_1400fe1f0;
  }
  else {
    puVar11 = (undefined *)*puVar1;
  }
  *param_3 = puVar11;
  param_3[1] = local_50;
  param_3[2] = lVar9;
  if ((uVar6 & 1) != 0) {
    *(byte *)((longlong)param_3 + 0x1c) = *(byte *)((longlong)param_3 + 0x1c) | 2;
  }
  if (((uVar6 & 0x100) != 0) &&
     ((pbVar8 = (byte *)FUN_14001c3f0(lVar3,"psow"), pbVar8 == (byte *)0x0 ||
      (bVar4 = FUN_14001c5d0(pbVar8,'\x01'), bVar4)))) {
    *(byte *)((longlong)param_3 + 0x1c) = *(byte *)((longlong)param_3 + 0x1c) | 0x10;
  }
  *(undefined4 *)(param_3 + 4) = 0;
  param_3[6] = lVar3;
  param_3[8] = 0;
  param_3[9] = 0;
  param_3[10] = 0;
  param_3[0xb] = DAT_14011cb50;
  return 0;
}

