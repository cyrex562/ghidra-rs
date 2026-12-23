
undefined8 FUN_1400078e0(undefined8 param_1,undefined8 param_2,int param_3,uint *param_4)

{
  int iVar1;
  uint uVar2;
  undefined1 (*pauVar3) [16];
  byte *pbVar4;
  uint uVar5;
  ulonglong in_stack_fffffffffffffd80;
  ulonglong uVar6;
  undefined4 uVar7;
  byte local_268 [512];
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  int local_48;
  
  uVar6 = in_stack_fffffffffffffd80 & 0xffffffff00000000;
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(0xfde9,0,param_2,0xffffffff,0,uVar6);
  uVar7 = (undefined4)(uVar6 >> 0x20);
  if (iVar1 == 0) {
    return 0xc0a;
  }
  pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar1 * 2);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    return 0xc0a;
  }
  FUN_1400d1de0(pauVar3,0,(longlong)iVar1 * 2);
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)
                    (0xfde9,0,param_2,0xffffffff,pauVar3,CONCAT44(uVar7,iVar1));
  if (iVar1 == 0) {
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)(pauVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar3);
    return 0xc0a;
  }
  local_58 = 0;
  uStack_50 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_48 = 0;
  iVar1 = 0;
  uVar2 = (*(code *)PTR_GetFileAttributesExW_14011c218)(pauVar3,0,&local_68);
  if (uVar2 == 0) {
    do {
      uVar2 = (*(code *)PTR_GetLastError_14011c278)();
      if ((DAT_14011cc08 <= iVar1) ||
         ((((0x3b < uVar2 - 5 || ((0x804000018000001U >> ((ulonglong)(uVar2 - 5) & 0x3f) & 1) == 0))
           && (uVar2 != 0x4cf)) && (uVar2 != 0x79)))) {
        if (iVar1 != 0) {
          FUN_140005f90(0x1b,(undefined1 (*) [16])
                             "delayed %dms for lock/sharing conflict at line %d",
                        (double)(ulonglong)(uint)(((iVar1 + 1) * iVar1 * DAT_14011cc0c) / 2),0xbacf)
          ;
        }
        if (uVar2 - 4 < 0xfffffffe) {
          if (DAT_14011ca28 != 0) {
            iVar1 = (*DAT_14011ca60)(pauVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(pauVar3);
          local_268[0] = 0;
          pbVar4 = local_268;
          FUN_14001f4e0(uVar2,500,(longlong)pbVar4);
          while ((0xd < *pbVar4 || ((0x2401U >> (*pbVar4 & 0x1f) & 1) == 0))) {
            pbVar4 = pbVar4 + 1;
          }
          *pbVar4 = 0;
          FUN_140005f90(0xd0a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                        2.36296776436493e-319,(ulonglong)uVar2);
          return 0xd0a;
        }
        uVar5 = 0xffffffff;
        uVar2 = 0;
        goto LAB_140007b86;
      }
      iVar1 = iVar1 + 1;
      (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar1);
      uVar2 = (*(code *)PTR_GetFileAttributesExW_14011c218)(pauVar3,0,&local_68);
    } while (uVar2 == 0);
  }
  uVar5 = 0xffffffff;
  if ((uStack_50._4_4_ != 0 || param_3 != 0) || local_48 != 0) {
    uVar5 = (uint)local_68;
  }
LAB_140007b86:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(pauVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar3);
  if (param_3 != 2) {
    if (param_3 == 1) {
      uVar2 = ~uVar5 & 1;
      goto LAB_140007bdb;
    }
    if (param_3 != 0) goto LAB_140007bdb;
  }
  uVar2 = (uint)(uVar5 != 0xffffffff);
LAB_140007bdb:
  *param_4 = uVar2;
  return 0;
}

