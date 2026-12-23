
undefined8 FUN_14001dcb0(longlong param_1,undefined8 *param_2)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  byte *pbVar4;
  byte local_218 [500];
  undefined4 local_24;
  
  iVar1 = (*(code *)PTR_GetFileSize_14011c230)(*(undefined8 *)(param_1 + 0x10),&local_24);
  *param_2 = CONCAT44(local_24,iVar1);
  uVar3 = 0;
  if ((iVar1 == -1) && (uVar2 = (*(code *)PTR_GetLastError_14011c278)(), uVar2 != 0)) {
    *(uint *)(param_1 + 0x20) = uVar2;
    local_218[0] = 0;
    pbVar4 = local_218;
    FUN_14001f4e0(uVar2,500,(longlong)pbVar4);
    while ((0xd < *pbVar4 || ((0x2401U >> (*pbVar4 & 0x1f) & 1) == 0))) {
      pbVar4 = pbVar4 + 1;
    }
    *pbVar4 = 0;
    uVar3 = 0x70a;
    FUN_140005f90(0x70a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.24676352446307e-319,
                  (ulonglong)uVar2);
  }
  return uVar3;
}

