
undefined8 FUN_14001db40(longlong param_1)

{
  int iVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  byte *pbVar5;
  double dVar6;
  byte local_218 [504];
  
  if ((*(longlong *)(param_1 + 0x48) == 0) ||
     (iVar1 = (*(code *)PTR_FlushViewOfFile_14011c770)(*(longlong *)(param_1 + 0x48),0), iVar1 != 0)
     ) {
    iVar1 = (*(code *)PTR_FlushFileBuffers_14011c140)(*(undefined8 *)(param_1 + 0x10));
    if (iVar1 != 0) {
      return 0;
    }
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    *(uint *)(param_1 + 0x20) = uVar2;
    local_218[0] = 0;
    pbVar5 = local_218;
    FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
    while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
      pbVar5 = pbVar5 + 1;
    }
    *pbVar5 = 0;
    uVar4 = 0x40a;
    uVar3 = 0x40a;
    dVar6 = 2.24473785531512e-319;
  }
  else {
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    *(uint *)(param_1 + 0x20) = uVar2;
    local_218[0] = 0;
    pbVar5 = local_218;
    FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
    while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
      pbVar5 = pbVar5 + 1;
    }
    *pbVar5 = 0;
    uVar4 = 0x180a;
    uVar3 = 0x180a;
    dVar6 = 2.24399675684636e-319;
  }
  FUN_140005f90(uVar3,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar6,(ulonglong)uVar2);
  return uVar4;
}

