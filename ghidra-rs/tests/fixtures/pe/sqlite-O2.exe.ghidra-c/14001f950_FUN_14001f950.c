
void FUN_14001f950(longlong param_1)

{
  int iVar1;
  uint uVar2;
  ulonglong *puVar3;
  ulonglong local_218 [3];
  undefined8 uStack_200;
  
  uStack_200 = 0;
  local_218[0] = 0;
  local_218[1] = 0;
  local_218[2] = (ulonglong)(DAT_14011ca20 + 2);
  puVar3 = local_218;
  iVar1 = (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,0x1fe,0,puVar3);
  if ((iVar1 == 0) && (uVar2 = (*(code *)PTR_GetLastError_14011c278)(), uVar2 != 0x9e)) {
    *(uint *)(param_1 + 0x20) = uVar2;
    local_218[0] = local_218[0] & 0xffffffffffffff00;
    FUN_14001f4e0(uVar2,500,(longlong)puVar3);
    while ((0xd < (byte)*puVar3 || ((0x2401U >> ((byte)*puVar3 & 0x1f) & 1) == 0))) {
      puVar3 = (ulonglong *)((longlong)puVar3 + 1);
    }
    *(byte *)puVar3 = 0;
    FUN_140005f90(0x80a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",2.25145714809856e-319,
                  (ulonglong)uVar2);
  }
  return;
}

