
undefined8 FUN_140007680(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  uint uVar2;
  undefined1 (*pauVar3) [16];
  undefined4 uVar4;
  char *pcVar5;
  undefined8 uVar6;
  byte *pbVar7;
  double dVar8;
  ulonglong uVar9;
  int iVar10;
  ulonglong in_stack_fffffffffffffdb0;
  byte local_238 [512];
  
  uVar9 = in_stack_fffffffffffffdb0 & 0xffffffff00000000;
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,param_2,0xffffffff,0,uVar9);
  uVar4 = (undefined4)(uVar9 >> 0x20);
  uVar6 = 0xc0a;
  if (iVar1 == 0) {
    return 0xc0a;
  }
  pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar1 * 2);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    return 0xc0a;
  }
  iVar10 = 0;
  FUN_1400d1de0(pauVar3,0,(longlong)iVar1 * 2);
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)
                    (0xfde9,0,param_2,0xffffffff,pauVar3,CONCAT44(uVar4,iVar1));
  if (iVar1 != 0) {
    uVar2 = (*(code *)PTR_GetFileAttributesW_14011c200)(pauVar3);
    if (uVar2 != 0xffffffff) {
      iVar10 = 0;
      do {
        if ((uVar2 & 0x10) != 0) {
          uVar2 = 0;
          goto LAB_1400077d7;
        }
        iVar1 = (*(code *)PTR_DeleteFileW_14011c0f8)(pauVar3);
        if (iVar1 != 0) {
          uVar6 = 0;
          goto joined_r0x00014000785d;
        }
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        if ((DAT_14011cc08 <= iVar10) ||
           ((((0x3b < uVar2 - 5 ||
              ((0x804000018000001U >> ((ulonglong)(uVar2 - 5) & 0x3f) & 1) == 0)) &&
             (uVar2 != 0x4cf)) && (uVar2 != 0x79)))) goto LAB_1400077d7;
        iVar10 = iVar10 + 1;
        (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar10);
        uVar2 = (*(code *)PTR_GetFileAttributesW_14011c200)(pauVar3);
      } while (uVar2 != 0xffffffff);
    }
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    uVar6 = 0x170a;
    if ((uVar2 & 0xfffffffe) == 2) {
joined_r0x00014000785d:
      if (iVar10 == 0) goto LAB_140007893;
      dVar8 = (double)(ulonglong)(uint)(((iVar10 + 1) * iVar10 * DAT_14011cc0c) / 2);
      pcVar5 = "delayed %dms for lock/sharing conflict at line %d";
      uVar4 = 0x1b;
      uVar9 = 0xba9d;
    }
    else {
LAB_1400077d7:
      local_238[0] = 0;
      pbVar7 = local_238;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar7);
      while ((0xd < *pbVar7 || ((0x2401U >> (*pbVar7 & 0x1f) & 1) == 0))) {
        pbVar7 = pbVar7 + 1;
      }
      *pbVar7 = 0;
      pcVar5 = "os_win.c:%d: (%lu) %s(%s) - %s";
      uVar6 = 0xa0a;
      uVar4 = 0xa0a;
      dVar8 = 2.36020099674822e-319;
      uVar9 = (ulonglong)uVar2;
    }
    FUN_140005f90(uVar4,(undefined1 (*) [16])pcVar5,dVar8,uVar9);
  }
LAB_140007893:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(pauVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar3);
  return uVar6;
}

