
undefined8 FUN_1400200d0(longlong param_1)

{
  int iVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined8 uVar4;
  ulonglong *puVar5;
  ulonglong in_stack_fffffffffffffdc8;
  ulonglong *puVar6;
  ulonglong local_218 [63];
  
  local_218[3] = 0;
  local_218[0] = 0;
  local_218[1] = 0;
  local_218[2] = 0x80;
  puVar5 = local_218;
  puVar6 = (ulonglong *)(in_stack_fffffffffffffdc8 & 0xffffffff00000000);
  iVar1 = (*(code *)PTR_LockFileEx_14011c488)(*(undefined8 *)(param_1 + 0x20),3,0,1,puVar6,puVar5);
  if (iVar1 != 0) {
    if (*(char *)(param_1 + 0x78) != '\0') {
      *(undefined1 *)(param_1 + 0x79) = 1;
      local_218[3] = 0;
      local_218[0] = 0;
      local_218[1] = 0;
      local_218[2] = 0x80;
      iVar1 = (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x20),0,1,0,puVar5);
      if (iVar1 == 0) {
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        *(undefined4 *)(param_1 + 0x88) = uVar2;
        return 0x508;
      }
      return 0x508;
    }
    uVar4 = FUN_14001d8b0(param_1 + 0x10,0);
    if ((int)uVar4 != 0) {
      local_218[3] = 0;
      local_218[0] = 0;
      local_218[1] = 0;
      local_218[2] = 0x80;
      iVar1 = (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x20),0,1,0,puVar5);
      if (iVar1 == 0) {
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        *(undefined4 *)(param_1 + 0x88) = uVar2;
      }
      uVar3 = (*(code *)PTR_GetLastError_14011c278)();
      local_218[0] = local_218[0] & 0xffffffffffffff00;
      FUN_14001f4e0(uVar3,500,(longlong)puVar5);
      while ((0xd < (byte)*puVar5 || ((0x2401U >> ((byte)*puVar5 & 0x1f) & 1) == 0))) {
        puVar5 = (ulonglong *)((longlong)puVar5 + 1);
      }
      *(byte *)puVar5 = 0;
      FUN_140005f90(0x120a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                    2.28564649079077e-319,(ulonglong)uVar3);
      return 0x120a;
    }
    local_218[3] = 0;
    local_218[0] = 0;
    local_218[1] = 0;
    local_218[2] = 0x80;
    puVar6 = local_218;
    iVar1 = (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x20),0,1,0,puVar6);
    if (iVar1 != 0) goto LAB_14002029d;
  }
  uVar2 = (*(code *)PTR_GetLastError_14011c278)();
  *(undefined4 *)(param_1 + 0x88) = uVar2;
LAB_14002029d:
  local_218[3] = 0;
  local_218[0] = 0;
  local_218[1] = 0;
  local_218[2] = 0x80;
  uVar4 = 0;
  iVar1 = (*(code *)PTR_LockFileEx_14011c488)
                    (*(undefined8 *)(param_1 + 0x20),1,0,1,(ulonglong)puVar6 & 0xffffffff00000000,
                     local_218);
  if (iVar1 == 0) {
    uVar2 = (*(code *)PTR_GetLastError_14011c278)();
    *(undefined4 *)(param_1 + 0x88) = uVar2;
    uVar4 = 5;
  }
  return uVar4;
}

