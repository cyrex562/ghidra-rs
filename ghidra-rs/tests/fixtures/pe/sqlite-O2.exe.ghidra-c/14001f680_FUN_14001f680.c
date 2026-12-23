
undefined8 FUN_14001f680(longlong param_1,ulonglong param_2)

{
  int iVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  double dVar7;
  undefined8 in_stack_fffffffffffffdb8;
  undefined4 uVar8;
  byte local_228 [508];
  uint local_2c;
  
  uVar8 = (undefined4)((ulonglong)in_stack_fffffffffffffdb8 >> 0x20);
  if (0 < *(int *)(param_1 + 0x3c)) {
    return 0;
  }
  if ((longlong)param_2 < 0) {
    iVar1 = (*(code *)PTR_GetFileSize_14011c230)(*(undefined8 *)(param_1 + 0x10),&local_2c);
    if ((iVar1 == -1) && (uVar2 = (*(code *)PTR_GetLastError_14011c278)(), uVar2 != 0)) {
      *(uint *)(param_1 + 0x20) = uVar2;
      local_228[0] = 0;
      pbVar5 = local_228;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
      while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
        pbVar5 = pbVar5 + 1;
      }
      *pbVar5 = 0;
      FUN_140005f90(0x70a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                    2.24676352446307e-319,(ulonglong)uVar2);
      return 0x70a;
    }
    param_2 = CONCAT44(local_2c,iVar1);
  }
  uVar6 = *(ulonglong *)(param_1 + 0x58);
  if ((longlong)param_2 < (longlong)*(ulonglong *)(param_1 + 0x58)) {
    uVar6 = param_2;
  }
  uVar4 = ~(ulonglong)(DAT_14011e964 - 1) & uVar6;
  if ((uVar4 == 0) && (0 < *(longlong *)(param_1 + 0x50))) {
    FUN_14001f2a0(param_1);
  }
  if (uVar4 == *(ulonglong *)(param_1 + 0x50)) {
    return 0;
  }
  FUN_14001f2a0(param_1);
  lVar3 = (*(code *)PTR_CreateFileMappingW_14011c0b0)
                    (*(undefined8 *)(param_1 + 0x10),0,2,uVar6 >> 0x20,CONCAT44(uVar8,(int)uVar4),0)
  ;
  *(longlong *)(param_1 + 0x40) = lVar3;
  if (lVar3 == 0) {
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    *(uint *)(param_1 + 0x20) = uVar2;
    local_228[0] = 0;
    pbVar5 = local_228;
    FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
    while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
      pbVar5 = pbVar5 + 1;
    }
    *pbVar5 = 0;
    dVar7 = 2.31331416695788e-319;
  }
  else {
    lVar3 = (*(code *)PTR_MapViewOfFile_14011c4a0)(lVar3,4,0,0,uVar4);
    if (lVar3 != 0) {
      *(longlong *)(param_1 + 0x48) = lVar3;
      *(ulonglong *)(param_1 + 0x50) = uVar4;
      return 0;
    }
    (*(code *)PTR_CloseHandle_14011c050)(*(undefined8 *)(param_1 + 0x40));
    *(undefined8 *)(param_1 + 0x40) = 0;
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    *(uint *)(param_1 + 0x20) = uVar2;
    local_228[0] = 0;
    pbVar5 = local_228;
    FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
    while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
      pbVar5 = pbVar5 + 1;
    }
    *pbVar5 = 0;
    dVar7 = 2.3142034851204e-319;
  }
  FUN_140005f90(0x180a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar7,(ulonglong)uVar2)
  ;
  return 0;
}

