
void FUN_14001f2a0(longlong param_1)

{
  int iVar1;
  uint uVar2;
  byte *pbVar3;
  double dVar4;
  byte local_218 [504];
  
  if (*(longlong *)(param_1 + 0x48) != 0) {
    iVar1 = (*(code *)PTR_UnmapViewOfFile_14011c590)();
    if (iVar1 == 0) {
      uVar2 = (*(code *)PTR_GetLastError_14011c278)();
      *(uint *)(param_1 + 0x20) = uVar2;
      local_218[0] = 0;
      pbVar3 = local_218;
      FUN_14001f4e0(uVar2,500,(longlong)pbVar3);
      while ((0xd < *pbVar3 || ((0x2401U >> (*pbVar3 & 0x1f) & 1) == 0))) {
        pbVar3 = pbVar3 + 1;
      }
      *pbVar3 = 0;
      dVar4 = 2.30896638927448e-319;
      goto LAB_14001f3fe;
    }
    *(undefined8 *)(param_1 + 0x48) = 0;
    *(undefined8 *)(param_1 + 0x50) = 0;
  }
  if (*(longlong *)(param_1 + 0x40) == 0) {
    return;
  }
  iVar1 = (*(code *)PTR_CloseHandle_14011c050)();
  if (iVar1 != 0) {
    *(undefined8 *)(param_1 + 0x40) = 0;
    return;
  }
  uVar2 = (*(code *)PTR_GetLastError_14011c278)();
  *(uint *)(param_1 + 0x20) = uVar2;
  local_218[0] = 0;
  pbVar3 = local_218;
  FUN_14001f4e0(uVar2,500,(longlong)pbVar3);
  while ((0xd < *pbVar3 || ((0x2401U >> (*pbVar3 & 0x1f) & 1) == 0))) {
    pbVar3 = pbVar3 + 1;
  }
  *pbVar3 = 0;
  dVar4 = 2.30950986148491e-319;
LAB_14001f3fe:
  FUN_140005f90(0x180a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",dVar4,(ulonglong)uVar2)
  ;
  return;
}

