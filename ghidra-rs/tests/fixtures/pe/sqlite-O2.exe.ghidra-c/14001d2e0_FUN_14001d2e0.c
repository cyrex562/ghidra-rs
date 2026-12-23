
undefined8 FUN_14001d2e0(longlong param_1)

{
  int iVar1;
  uint uVar2;
  byte *pbVar3;
  byte local_218 [504];
  
  FUN_14001f2a0(param_1);
  iVar1 = (*(code *)PTR_CloseHandle_14011c050)(*(undefined8 *)(param_1 + 0x10));
  if (iVar1 == 0) {
    (*(code *)PTR_Sleep_14011c530)(100);
    iVar1 = (*(code *)PTR_CloseHandle_14011c050)(*(undefined8 *)(param_1 + 0x10));
    if (iVar1 == 0) {
      (*(code *)PTR_Sleep_14011c530)(100);
      iVar1 = (*(code *)PTR_CloseHandle_14011c050)(*(undefined8 *)(param_1 + 0x10));
      if (iVar1 == 0) {
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        local_218[0] = 0;
        pbVar3 = local_218;
        FUN_14001f4e0(uVar2,500,(longlong)pbVar3);
        while ((0xd < *pbVar3 || ((0x2401U >> (*pbVar3 & 0x1f) & 1) == 0))) {
          pbVar3 = pbVar3 + 1;
        }
        *pbVar3 = 0;
        FUN_140005f90(0x100a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                      2.22680327237108e-319,(ulonglong)uVar2);
        return 0x100a;
      }
    }
  }
  *(undefined8 *)(param_1 + 0x10) = 0;
  return 0;
}

