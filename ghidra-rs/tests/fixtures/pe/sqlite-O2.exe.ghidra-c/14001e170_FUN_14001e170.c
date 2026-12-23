
undefined8 FUN_14001e170(longlong param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined8 uVar5;
  ulonglong *puVar6;
  ulonglong *puVar7;
  ulonglong local_248 [3];
  undefined8 uStack_230;
  
  bVar1 = *(byte *)(param_1 + 0x18);
  uVar5 = 0;
  if (bVar1 < 4) {
LAB_14001e2bd:
    if (bVar1 < 2) goto LAB_14001e2f8;
  }
  else {
    uStack_230 = 0;
    local_248[0] = 0;
    local_248[1] = 0;
    local_248[2] = (ulonglong)(DAT_14011ca20 + 2);
    puVar6 = local_248;
    uVar5 = 0;
    puVar7 = puVar6;
    (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,0x1fe,0,puVar6);
    if (param_2 == 1) {
      uStack_230 = 0;
      local_248[0] = 0;
      local_248[1] = 0;
      local_248[2] = (ulonglong)(DAT_14011ca20 + 2);
      uVar5 = 0;
      iVar2 = (*(code *)PTR_LockFileEx_14011c488)
                        (*(undefined8 *)(param_1 + 0x10),1,0,0x1fe,
                         (ulonglong)puVar7 & 0xffffffff00000000,puVar6);
      if (iVar2 == 0) {
        uVar3 = (*(code *)PTR_GetLastError_14011c278)();
        *(undefined4 *)(param_1 + 0x20) = uVar3;
        uVar4 = (*(code *)PTR_GetLastError_14011c278)();
        local_248[0] = local_248[0] & 0xffffffffffffff00;
        FUN_14001f4e0(uVar4,500,(longlong)puVar6);
        while ((0xd < (byte)*puVar6 || ((0x2401U >> ((byte)*puVar6 & 0x1f) & 1) == 0))) {
          puVar6 = (ulonglong *)((longlong)puVar6 + 1);
        }
        *(byte *)puVar6 = 0;
        uVar5 = 0x80a;
        FUN_140005f90(0x80a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                      2.26262303169457e-319,(ulonglong)uVar4);
        goto LAB_14001e2bd;
      }
    }
  }
  uStack_230 = 0;
  local_248[0] = 0;
  local_248[1] = 0;
  local_248[2] = (ulonglong)(DAT_14011ca20 + 1);
  (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,1,0,local_248);
LAB_14001e2f8:
  if (bVar1 != 0 && param_2 == 0) {
    FUN_14001f950(param_1);
  }
  if (2 < bVar1) {
    uStack_230 = 0;
    local_248[0] = 0;
    local_248[1] = 0;
    local_248[2] = (ulonglong)DAT_14011ca20;
    (*(code *)PTR_UnlockFileEx_14011c578)(*(undefined8 *)(param_1 + 0x10),0,1,0,local_248);
  }
  *(char *)(param_1 + 0x18) = (char)param_2;
  return uVar5;
}

