
undefined8 FUN_14001d8b0(longlong param_1,ulonglong param_2)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  ulonglong uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  double dVar7;
  byte local_238 [508];
  uint local_3c;
  
  uVar3 = 0;
  if (*(int *)(param_1 + 0x3c) < 1) {
    if (0 < (int)*(uint *)(param_1 + 0x38)) {
      uVar4 = (ulonglong)*(uint *)(param_1 + 0x38);
      uVar6 = (param_2 + uVar4) - 1;
      if (uVar6 >> 0x20 == 0) {
        uVar4 = (uVar6 & 0xffffffff) % uVar4;
      }
      else {
        uVar4 = (longlong)uVar6 % (longlong)uVar4;
      }
      param_2 = uVar6 - uVar4;
    }
    if (*(longlong *)(param_1 + 0x48) == 0) {
      uVar4 = 0;
    }
    else {
      uVar4 = *(ulonglong *)(param_1 + 0x50);
    }
    FUN_14001f2a0(param_1);
    local_3c = (uint)(param_2 >> 0x20) & 0x7fffffff;
    iVar1 = (*(code *)PTR_SetFilePointer_14011c518)
                      (*(undefined8 *)(param_1 + 0x10),param_2 & 0xffffffff,&local_3c,0);
    if ((iVar1 == -1) && (uVar2 = (*(code *)PTR_GetLastError_14011c278)(), uVar2 != 0)) {
      *(uint *)(param_1 + 0x20) = uVar2;
      local_238[0] = 0;
      pbVar5 = local_238;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
      while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
        pbVar5 = pbVar5 + 1;
      }
      *pbVar5 = 0;
      pbVar5 = local_238;
      FUN_140005f90(0x160a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                    2.22206024217101e-319,(ulonglong)uVar2);
      uVar2 = *(uint *)(param_1 + 0x20);
      local_238[0] = 0;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
      while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
        pbVar5 = pbVar5 + 1;
      }
      *pbVar5 = 0;
      dVar7 = 2.2392043200817e-319;
    }
    else {
      iVar1 = (*(code *)PTR_SetEndOfFile_14011c500)(*(undefined8 *)(param_1 + 0x10));
      if ((iVar1 != 0) || (uVar2 = (*(code *)PTR_GetLastError_14011c278)(), uVar2 == 0x4c8)) {
        if ((longlong)uVar4 < 1) {
          return 0;
        }
        if ((longlong)param_2 < (longlong)uVar4) {
          uVar4 = 0xffffffffffffffff;
        }
        FUN_14001f680(param_1,uVar4);
        return 0;
      }
      *(uint *)(param_1 + 0x20) = uVar2;
      local_238[0] = 0;
      pbVar5 = local_238;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
      while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
        pbVar5 = pbVar5 + 1;
      }
      *pbVar5 = 0;
      dVar7 = 2.23945135290462e-319;
    }
    FUN_140005f90(0x60a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar7,(ulonglong)uVar2
                 );
    uVar3 = 0x60a;
  }
  return uVar3;
}

